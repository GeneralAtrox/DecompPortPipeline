"""An oracle for x86-64 and AArch64: Zword works out what the original's code does, and the same for
the compiled candidate. Neither is started; `zword emulate` runs its own model of the instructions.

Zword's arithmetic is a model too. An instruction that it does not know ends the run, which is then
a fault and never a pass. For i386 and MIPS use Zword32Backend with Zword32Decoder: version
0.2.3 decodes these architectures, but its emulate command explicitly refuses both.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import cached_property, partial
from pathlib import Path
from typing import Callable, Hashable, Mapping, Sequence

import capstone

from core.broker_zword import ZWORD_DEFAULT, ZWORD_NAMES, vet_binary, vet_tool
from core.cleanroom import assert_clean_room_path
from core.run_scope import compiler_timeout
from formats import FormatError, load_binary, load_object
from modes.mode_c.jump_tables import Read
from modes.mode_c.jump_tables_64 import disassembled, jumps_64
from modes.mode_c.linked_x64 import linked_x64
from modes.mode_c.blocks import Step, blocks_of
from modes.mode_c.cli import Backend32 as Zword32Backend, Decoder as Zword32Decoder
from modes.mode_c.memory import Moment, Stack, seen_by_callees
from modes.mode_c.mutants import Mutant, c_mutants
from modes.mode_c.oracle import CandidateError, Fill, OracleError
from modes.mode_c.vectors import Call, Parameter, Trace, Vector, junk, make_vectors
from modes.mode_c.zword_run import Return, identity_of, returned, run_tool

ARCHES = {
    "x86_64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
    "aarch64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN),
}
VISUAL_STUDIO = Path(r"C:\Program Files\Microsoft Visual Studio")
_OBJECTS = (b"\x64\x86", b"\x64\xaa")  # COFF objects for x86-64 and AArch64
MAX_INSTRUCTIONS = 50_000
MAX_TRACE = 256
MAX_ROWS = 64  # calls, and ranges of memory, in one answer
WORKERS = 8
_STACK = 0x7FEF_FFFF_F000  # where the stack ends
_STACK_JUNK = 1024  # bytes below the frame of the caller
_STACK_ENTRY = 0x7FEF_FFFF_EFF8
_STACK_SIZE = 0x10_0000
_HOME = 0x28  # above it: the return address, and room of the callee's own for four arguments
MAX_WINDOWS = 32  # runs of MAX_TRACE instructions that are looked through
# What the caller has in the registers that a function must give back. Where these numbers lie on the
# stack, they were saved there.
_KEPT = {
    "x86_64": ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"),
    "aarch64": tuple(f"x{number}" for number in range(19, 31)),
}
_SAVED = 0x5AFE_C0DE_0000_0000

# Compiles a candidate in a folder and gives the object, or raises CandidateError.
Compile = Callable[[str, Path], Path]


@dataclass(frozen=True)
class Code:
    """A function in a file. `code` are its bytes and `va` its address, for the blocks."""

    path: Path
    function: str  # a name, or an address such as 0x140001000
    va: int = 0
    code: bytes = b""


@dataclass(frozen=True)
class Callee:
    """A function that is called: what the original's file and the candidate call it, and how many
    arguments it takes. What is in the registers beyond them is no argument."""

    original: str
    candidate: str
    arity: int


@dataclass(frozen=True)
class _Layout:
    """The basic block of each instruction that a function can come to. One that `is_moved` was laid
    out for `va`, and may be run at another address."""

    va: int
    blocks: Mapping[int, int]
    is_moved: bool = False


def visual_cpp(tool: Path, flags: Sequence[str] = ("/O2", "/GS-")) -> Compile:
    """The compiler of this machine's Visual Studio, for candidates as C."""
    compiler = vet_tool(tool, frozenset({"cl.exe"}), (VISUAL_STUDIO,))

    def compile_one(source: str, folder: Path) -> Path:
        text, found = folder / "work.c", folder / "work.obj"
        text.write_text(source, encoding="utf-8")
        command = [str(compiler), "/nologo", "/c", *flags, f"/Fo{found}", str(text)]
        try:
            done = run_tool(command, compiler_timeout(60.0), cwd=folder)
        except subprocess.TimeoutExpired as error:
            raise CandidateError("the compiler gave no result") from error
        if done.returncode or not found.is_file():
            raise CandidateError(done.stdout.decode("utf-8", "replace")[-400:])
        return found

    return compile_one


@dataclass
class ZwordEmulateBackend:
    """`scratch` is a folder of this backend's own. `returns` is the integer width in bits,
    0 for void, or "float" or "double" for an FP return."""

    original: Code
    symbol: str
    parameters: Sequence[Parameter]
    compile: Compile
    scratch: Path
    callees: Sequence[Callee] = ()
    arch: str = "x86_64"
    returns: Return = 32
    tool: Path = ZWORD_DEFAULT
    timeout_s: float = 60.0
    fills: tuple[Fill, ...] = ("zero", "junk")
    _objects: dict[str, Path] = field(default_factory=dict, repr=False)
    _layouts: dict[Path, _Layout] = field(default_factory=dict, repr=False)  # of the candidates
    _known: dict[tuple, Trace] = field(default_factory=dict, repr=False)  # runs that were made
    _is_object: bool = field(default=False, repr=False)

    def __post_init__(self) -> None:
        if self.arch not in ARCHES:
            raise ValueError(f"Zword cannot emulate {self.arch}; it can {', '.join(ARCHES)}")
        self.tool = vet_tool(self.tool, ZWORD_NAMES)
        path = assert_clean_room_path(self.original.path)
        with open(path, "rb") as handle:
            self._is_object = handle.read(2) in _OBJECTS
        if not self._is_object:
            vet_binary(path)
        self.scratch.mkdir(parents=True, exist_ok=True)

    def vectors(self) -> Sequence[Vector]:
        return make_vectors(self.parameters, [callee.original for callee in self.callees])

    def _laid_out(self, code: bytes, va: int, memory: Callable[[], tuple[bytes, Read]], whose: str) -> dict[int, int]:
        """The block of each instruction. `memory` is only asked for if there are indirect jumps."""
        rows = disassembled(ARCHES[self.arch], code, va)
        jumps = jumps_64(rows, lambda place, size: None)
        if jumps:
            try:
                linked, read = memory()
            except FormatError as error:
                raise OracleError(f"the {whose}'s jump tables cannot be read: {error}") from error
            jumps = jumps_64(disassembled(ARCHES[self.arch], linked, va), read)
        if unknown := [place for place, targets in jumps.items() if targets is None]:
            raise OracleError(f"nobody knows where the {whose}'s jump at {unknown[0]:#x} leads")
        steps = []
        for row in rows:
            if (targets := jumps.get(row.address)) is not None:
                steps.append(Step(row.address, targets, False))
                continue
            ends = row.group(capstone.CS_GRP_RET) or row.mnemonic in ("jmp", "b", "int3", "ud2", "udf")
            targets = ()
            if row.group(capstone.CS_GRP_JUMP) and row.operands and row.operands[-1].type == capstone.CS_OP_IMM:
                targets = (row.operands[-1].imm,)
            steps.append(Step(row.address, targets, not ends))
        return blocks_of(steps)

    def _memory(self) -> tuple[bytes, Read]:
        """The original's code as it is in memory, and what lies around it."""
        code, va = self.original.code, self.original.va
        if self._is_object:
            return self._object_memory(self.original.path, self.original.function, va, len(code))
        image = load_binary(self.original.path)

        def read(place: int, size: int) -> bytes | None:
            try:
                return image.read_va(place, size)
            except FormatError:
                return None

        return code, read

    def _object_memory(self, path: Path, name: str, va: int, size: int) -> tuple[bytes, Read]:
        record = load_object(path).slice_symbol(name)
        if self.arch != "x86_64":
            return record.raw_bytes[:size], lambda place, size: None
        return linked_x64(record.raw_bytes[:size], va, record.relocs)

    @cached_property
    def _blocks(self) -> dict[int, int]:
        return self._laid_out(self.original.code, self.original.va, self._memory, "original")

    def _candidate_layout(self, path: Path) -> _Layout:
        if path not in self._layouts:
            va = self.original.va
            try:
                code = load_object(path).slice_symbol(self.symbol).raw_bytes
                memory = partial(self._object_memory, path, self.symbol, va, len(code))
                blocks = self._laid_out(code, va, memory, "candidate")
            except (FormatError, OracleError) as error:
                raise CandidateError(str(error)) from error
            self._layouts[path] = _Layout(va, blocks, True)
        return self._layouts[path]

    def blocks(self) -> frozenset[int]:
        return frozenset(self._blocks.values())

    def reference(self, vectors: Sequence[Vector], fill: Fill) -> list[Trace]:
        names = {callee.original: callee for callee in self.callees}
        layout = _Layout(self.original.va, self._blocks)
        return self._run_all(self.original.path, self.original.function, vectors, fill, names, layout)

    def candidate(self, source: str, vectors: Sequence[Vector], fill: Fill) -> list[Trace]:
        names = {callee.candidate: callee for callee in self.callees}
        path = self._object(source)
        return self._run_all(path, self.symbol, vectors, fill, names, self._candidate_layout(path))

    def mutants(self, source: str) -> Sequence[Mutant]:
        return c_mutants(source, self.symbol)

    def identity(self, source: str) -> Hashable | None:
        return identity_of(self._object(source), self.symbol)

    def _object(self, source: str) -> Path:
        key = hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]
        if key not in self._objects:
            folder = self.scratch / key
            folder.mkdir(exist_ok=True)
            self._objects[key] = self.compile(source, folder)
        return self._objects[key]

    def _run_all(
        self, path: Path, function: str, vectors: Sequence[Vector], fill: Fill, names: Mapping[str, Callee],
        layout: _Layout,
    ) -> list[Trace]:  # fmt: skip
        def run(vector: Vector) -> Trace:
            key = path, function, vector.content, fill
            if key not in self._known:
                self._known[key] = self._run(path, function, vector, fill, names, layout)
            return self._known[key]

        with ThreadPoolExecutor(WORKERS) as pool:
            return list(pool.map(run, vectors))

    def _run(
        self, path: Path, function: str, vector: Vector, fill: Fill, names: Mapping[str, Callee],
        layout: _Layout,
    ) -> Trace:  # fmt: skip
        given = []
        for value in vector.arguments:
            given += ["--arg", f"hex:{value.hex()}" if isinstance(value, bytes) else str(value)]
        results = dict(vector.results)
        for name, callee in names.items():
            given += ["--stub", f"{name}={results[callee.original]}"]
        for number, name in enumerate(_KEPT[self.arch]):
            given += ["--reg", f"{name}={_SAVED + number:#x}"]
        if fill == "junk":
            given += ["--patch", f"{_STACK_ENTRY - _STACK_JUNK:#x}={junk(_STACK_JUNK).hex()}"]

        def emulate(*more: str, limit: int = MAX_INSTRUCTIONS) -> dict:
            return self._emulate(path, function, [*given, "--max-instructions", str(limit), *more])

        try:
            return self._trace(emulate, names, layout)
        except subprocess.TimeoutExpired:
            return Trace(fault=f"no end after {self.timeout_s:g} s")

    def _emulate(self, path: Path, function: str, given: Sequence[str]) -> dict:
        command = [
            str(self.tool), "emulate", str(path), function, "--store", str(self.scratch / "store"),
            "--budget-ms", str(int(self.timeout_s * 500)), "--trace", str(MAX_TRACE),
            "--limit", str(MAX_ROWS), *given,
        ]  # fmt: skip
        env = os.environ | {"ZWORD_STATE_DIR": str(self.scratch / "state")}
        env.pop("ZWORD_SYMBOL_PATH", None)
        done = run_tool(command, self.timeout_s, env=env)
        try:
            answer = json.loads(done.stdout.decode("utf-8", "replace"))
        except json.JSONDecodeError as error:
            said = done.stderr.decode("utf-8", "replace")[-300:]
            raise OracleError(f"zword gave code {done.returncode}: {said}") from error
        if "stop" not in answer:
            raise OracleError(f"zword did not run {function}: {str(answer)[:300]}")
        return answer

    def _trace(self, emulate: Callable[..., dict], names: Mapping[str, Callee], layout: _Layout) -> Trace:
        """What one run gave. Anything that is not wholly known makes it a fault, and so does an
        instruction in none of the function's blocks: then a jump leads where nobody saw it lead."""
        answer = emulate()
        stop, calls, memory = answer["stop"], answer["calls"], answer["memory_written"]
        if answer["status"] != "complete" or stop["reason"] != "returned":
            why = stop.get("why") or stop.get("instruction") or ""
            return Trace(fault=f"{stop['reason']} {why}".strip())
        ran = self._ran(answer, emulate)
        if len(ran) != answer["instructions"]:
            return Trace(fault="it runs too long to see all of it")
        moved = int(answer["entry"]["address"], 16) - layout.va if layout.is_moved else 0
        blocks = frozenset(layout.blocks[at - moved] for at in ran if at - moved in layout.blocks)
        if unseen := [at for at in ran if at - moved not in layout.blocks]:
            return Trace(blocks=blocks, fault=f"it comes to {unseen[0]:#x}, which is in no known block")
        if calls["truncated"] or memory["next_offset"] is not None:
            return Trace(blocks=blocks, fault="it did more than Zword lists")
        try:
            writes, _ = self._written(answer)
            made = self._calls(answer, emulate, names, bool(writes), ran)
        except _NotKnown as error:
            return Trace(blocks=blocks, fault=str(error))
        try:
            value = returned(answer.get("return", {}), self.arch, self.returns)
        except ValueError as error:
            return Trace(blocks=blocks, fault=str(error))
        return Trace(value, writes, made, (), blocks)

    def _written(self, answer: dict) -> tuple[dict[tuple[str, int], int], dict[int, int]]:
        """What was written into the arguments, and onto the stack without the saved registers."""
        buffers = [
            (f"arg{row['index'] - 1}", int(row["value"], 16), row["buffer"]["size"])
            for row in answer["entry"]["arguments"]
            if "buffer" in row
        ]
        writes, own = {}, {}
        for part in answer["memory_written"]["ranges"]:
            start, data = int(part["address"], 16), bytes.fromhex(part["bytes"])
            if len(data) != part["length"]:
                raise _NotKnown(f"a write at {start:#x} that Zword does not show whole")
            if _STACK - _STACK_SIZE <= start < _STACK + _HOME:
                own |= {start + at: byte for at, byte in enumerate(data)}
                continue
            home = next((b for b in buffers if b[1] <= start and start + len(data) <= b[1] + b[2]), None)
            if home is None:
                raise _NotKnown(f"a write at {start:#x}, which is no argument's")
            writes |= {(home[0], start - home[1] + at): byte for at, byte in enumerate(data)}
        saved = {_SAVED + number for number in range(len(_KEPT[self.arch]))}
        for place in [at for at in own if at % 8 == 0]:
            word = bytes(own.get(place + step, 0) for step in range(8))
            if int.from_bytes(word, "little") in saved:
                for step in range(8):
                    del own[place + step]
        return writes, own

    def _calls(
        self, answer: dict, emulate: Callable[..., dict], names: Mapping[str, Callee], has_written: bool,
        ran: Sequence[int],
    ) -> tuple[Call, ...]:  # fmt: skip
        """The calls, each with the memory that its callee finds. For that the run is made again, up
        to the call. A run that left nothing in memory, and gives no address of its own, needs none."""
        targets, given = [], []
        for row in answer["calls"]["rows"]:
            callee = names.get(row["name"])
            if callee is None or callee.arity > len(row["arguments"]):
                raise _NotKnown(f"a call of {row['name']}, which was not described")
            targets.append(callee.original)
            given.append(tuple(int(value, 16) for value in row["arguments"][: callee.arity]))
        low, high = _STACK - _STACK_SIZE, _STACK + _HOME
        if not has_written and not any(low <= value < high for values in given for value in values):
            return tuple(map(Call, targets, given))
        moments = []
        for values, count in zip(given, self._when(answer, ran)):
            writes, own = {}, {}
            if count:
                before = emulate("--include-stack", limit=count)
                if before["instructions"] != count or before["memory_written"]["next_offset"] is not None:
                    raise _NotKnown("it did more before a call than Zword lists")
                writes, own = self._written(before)
            moments.append(Moment(values, writes, Stack(low, high, own, 8, "little")))
        return tuple(Call(name, *seen) for name, seen in zip(targets, seen_by_callees(moments)))

    @staticmethod
    def _ran(answer: dict, emulate: Callable[..., dict]) -> list[int]:
        """The address of each instruction that ran, or only of the last ones if there are too many."""
        total, rows = answer["instructions"], list(answer["trace"])
        while len(rows) < total <= MAX_WINDOWS * MAX_TRACE:
            earlier = emulate(limit=total - len(rows))["trace"]
            if not earlier:
                break
            rows = [*earlier, *rows]
        return [int(row["at"], 16) for row in rows]

    @staticmethod
    def _when(answer: dict, ran: Sequence[int]) -> list[int]:
        """How many instructions ran before each call."""
        found: list[int] = []
        for row in reversed(answer["calls"]["rows"]):
            place, end = int(row["at"], 16), found[-1] if found else len(ran)
            at = next((at for at in range(end - 1, -1, -1) if ran[at] == place), None)
            if at is None:
                raise _NotKnown(f"a call at {place:#x} that is not among what ran")
            found.append(at)
        return found[::-1]


class _NotKnown(Exception):
    """A run did something that cannot be shown whole."""
