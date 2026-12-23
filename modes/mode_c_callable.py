"""An oracle in this process: original and candidate are small Python functions on a machine with
memory and calls. It shows that the judge itself works, quickly and with no program at all.

The text of a candidate is executed, so this is for the pipeline's own checks. Never give it what a
worker wrote.
"""
from __future__ import annotations

import ast
import copy
import dis
import sys
from functools import cached_property
from types import CodeType, FrameType
from typing import Callable, Hashable, Iterator, Sequence

from modes.mode_c_blocks import Step, blocks_of
from modes.mode_c_mutants import Mutant, numbered
from modes.mode_c_oracle import CandidateError, Fill
from modes.mode_c_vectors import Call, Parameter, Trace, Vector, junk, make_vectors

MAX_STEPS = 20_000
_BUILTINS = {"range": range, "len": len, "min": min, "max": max, "abs": abs}
_MASK = 0xFFFFFFFF
_RELOPS = {
    ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt, ast.Eq: ast.NotEq, ast.NotEq: ast.Eq,
}  # fmt: skip
_BINARY = {
    "arith": {ast.Add: ast.Sub, ast.Sub: ast.Add},
    "bitwise": {ast.BitAnd: ast.BitOr, ast.BitOr: ast.BitAnd},
    "shift": {ast.LShift: ast.RShift, ast.RShift: ast.LShift},
}


class _TooLong(Exception):
    """The function does not end."""


class Machine:
    """What a function works on. Buffers are named `arg0`, `arg1`, …; `frame` gives memory of its
    own, which holds what `fill` says until it is written."""

    def __init__(self, vector: Vector, fill: Fill) -> None:
        self._memory = {
            f"arg{at}": bytearray(value)
            for at, value in enumerate(vector.arguments)
            if isinstance(value, bytes)
        }
        self._results, self._fill, self._frames = dict(vector.results), fill, 0
        self.writes: dict[tuple[str, int], int] = {}
        self.calls: list[Call] = []
        self.state: dict[str, int] = {}

    def frame(self, size: int) -> str:
        name = f"frame{self._frames}"
        self._frames += 1
        self._memory[name] = bytearray(junk(size) if self._fill == "junk" else size)
        return name

    def read(self, place: str, offset: int, size: int = 4) -> int:
        memory = self._memory[place]
        if not 0 <= offset <= len(memory) - size:
            raise IndexError(f"a read at {place}+{offset:#x}")
        return int.from_bytes(memory[offset : offset + size], "little")

    def write(self, place: str, offset: int, value: int, size: int = 4) -> None:
        memory = self._memory[place]
        if not 0 <= offset <= len(memory) - size:
            raise IndexError(f"a write at {place}+{offset:#x}")
        data = (value & ((1 << 8 * size) - 1)).to_bytes(size, "little")
        memory[offset : offset + size] = data
        if not place.startswith("frame"):
            self.writes |= {(place, offset + at): byte for at, byte in enumerate(data)}

    def call(self, target: str, *arguments: int) -> int:
        self.calls.append(Call(target, tuple(value & _MASK for value in arguments)))
        return self._results.get(target, 0)


def _blocks_of(code: CodeType) -> dict[int, int]:
    """The basic block of each instruction of a Python function."""
    steps = []
    for row in dis.get_instructions(code):
        jumps = row.opcode in dis.hasjrel or row.opcode in dis.hasjabs
        ends = row.opname.startswith(("RETURN", "RAISE", "RERAISE", "JUMP"))
        steps.append(Step(row.offset, (row.argval,) if jumps else (), not ends))
    return blocks_of(steps)


class CallableOracleBackend:
    """`original` and every candidate define a function `name(machine, …)` with one argument for
    each parameter: a number, or the name of a buffer."""

    fills: tuple[Fill, ...] = ("zero", "junk")

    def __init__(
        self, original: str, name: str, parameters: Sequence[Parameter],
        callees: Sequence[str] = (), *, vectors: Sequence[Vector] | None = None,
    ) -> None:  # fmt: skip
        self.name, self._original = name, original
        self._vectors = vectors or make_vectors(parameters, callees)

    def _function(self, source: str) -> Callable:
        space: dict = {"__builtins__": _BUILTINS}
        try:
            exec(compile(source, "<candidate>", "exec"), space)  # noqa: S102 - see the module's text
        except SyntaxError as error:
            raise CandidateError(str(error)) from error
        if not callable(space.get(self.name)):
            raise CandidateError(f"it does not define {self.name}")
        return space[self.name]

    @cached_property
    def _reference(self) -> tuple[Callable, dict[int, int]]:
        function = self._function(self._original)
        return function, _blocks_of(function.__code__)

    def vectors(self) -> Sequence[Vector]:
        return self._vectors

    def blocks(self) -> frozenset[int]:
        return frozenset(self._reference[1].values())

    def reference(self, vectors: Sequence[Vector], fill: Fill) -> list[Trace]:
        function, blocks = self._reference
        return [self._run(function, vector, fill, blocks) for vector in vectors]

    def candidate(self, source: str, vectors: Sequence[Vector], fill: Fill) -> list[Trace]:
        function = self._function(source)
        return [self._run(function, vector, fill, {}) for vector in vectors]

    def mutants(self, source: str) -> Sequence[Mutant]:
        return python_mutants(source)

    def identity(self, source: str) -> Hashable | None:
        code = self._function(source).__code__
        return code.co_code, code.co_consts, code.co_names, code.co_varnames

    @staticmethod
    def _run(function: Callable, vector: Vector, fill: Fill, blocks: dict[int, int]) -> Trace:
        machine, hit, steps = Machine(vector, fill), set(), 0

        def watch(frame: FrameType, event: str, _: object) -> Callable | None:
            nonlocal steps
            if frame.f_code is not function.__code__:
                return None
            frame.f_trace_opcodes = True
            steps += 1
            if steps > MAX_STEPS:
                raise _TooLong
            if event == "opcode" and frame.f_lasti in blocks:
                hit.add(blocks[frame.f_lasti])
            return watch

        arguments = [
            f"arg{at}" if isinstance(value, bytes) else value for at, value in enumerate(vector.arguments)
        ]
        fault, returned, before = None, None, sys.gettrace()
        sys.settrace(watch)
        try:
            returned = function(machine, *arguments)
        except Exception as error:  # noqa: BLE001 - whatever goes wrong is the function's result
            fault = f"{type(error).__name__}: {error}"
        finally:
            sys.settrace(before)
        value = None if returned is None else int(returned) & _MASK
        state = tuple(sorted(machine.state.items()))
        return Trace(value, machine.writes, tuple(machine.calls), state, frozenset(hit), fault)


def _changes(node: ast.AST) -> Iterator[tuple[str, Callable[[ast.AST], None]]]:
    """What can be done to one node; each change is made on a copy of the tree."""

    def put(name: str, value: object) -> Callable[[ast.AST], None]:
        return lambda own: setattr(own, name, value)

    if isinstance(node, ast.Compare) and (new := _RELOPS.get(type(node.ops[0]))):
        yield "relop", put("ops", [new(), *node.ops[1:]])
    if isinstance(node, (ast.BinOp, ast.AugAssign)):
        for operator, swap in _BINARY.items():
            if new := swap.get(type(node.op)):
                yield operator, put("op", new())
    if isinstance(node, ast.Constant) and type(node.value) is int:
        yield "const", put("value", node.value + 1)
    if isinstance(node, (ast.If, ast.While)):
        yield "negate", put("test", ast.UnaryOp(ast.Not(), node.test))
    if isinstance(node, ast.Return) and not (isinstance(node.value, ast.Constant) or node.value is None):
        yield "return0", put("value", ast.Constant(0))
    if isinstance(node, ast.Call) and len(node.args) > 1:
        texts = list(map(ast.dump, node.args))
        at = next((i for i in range(len(texts) - 1) if texts[i] != texts[i + 1]), None)
        if at is not None:
            swapped = [*node.args[:at], node.args[at + 1], node.args[at], *node.args[at + 2 :]]
            yield "swap_args", put("args", swapped)
    for name in ("body", "orelse"):
        rows = getattr(node, name, None)
        for at, row in enumerate(rows if isinstance(rows, list) else ()):
            if isinstance(row, (ast.Assign, ast.AugAssign, ast.Expr)):
                yield "delete", put(name, [*rows[:at], ast.Pass(), *rows[at + 1 :]])


def python_mutants(source: str) -> list[Mutant]:
    """The nine operators on a Python function."""
    tree = ast.parse(source)
    plain = ast.unparse(tree).splitlines()

    def found() -> Iterator[tuple[str, int, tuple[str, str], str]]:
        for place, node in enumerate(ast.walk(tree)):
            for operator, change in _changes(node):
                other = copy.deepcopy(tree)
                change(next(own for at, own in enumerate(ast.walk(other)) if at == place))
                text = ast.unparse(ast.fix_missing_locations(other))
                rows = text.splitlines()
                line = next((i for i, pair in enumerate(zip(plain, rows)) if pair[0] != pair[1]), None)
                if line is not None:
                    yield operator, line + 1, (plain[line].strip(), rows[line].strip()), text

    return numbered(found())
