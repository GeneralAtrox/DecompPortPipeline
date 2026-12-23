"""An oracle for x86-64 and AArch64: Zword works out what the original's code does, and the same for
the compiled candidate. Neither is started; `zword emulate` runs its own model of the instructions.

Zword's arithmetic is a model too. An instruction that it does not know ends the run, which is then
a fault and never a pass.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Callable, Hashable, Mapping, Sequence

import capstone

from core.broker_zword import ZWORD_DEFAULT, ZWORD_NAMES, vet_binary, vet_tool
from core.cleanroom import assert_clean_room_path
from formats import FormatError, load_binary, load_object
from modes.jump_tables import Read, Targets
from modes.jump_tables_64 import disassembled, jumps_64, linked_x64
from modes.mode_c_blocks import Step, blocks_of
from modes.mode_c_memory import Moment, Stack, seen_by_callees
from modes.mode_c_mutants import Mutant, c_mutants
from modes.mode_c_oracle import CandidateError, Fill, OracleError
from modes.mode_c_vectors import Call, Parameter, Trace, Vector, junk, make_vectors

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
MAX_WINDOWS = 8  # runs of MAX_TRACE instructions that are looked through for the calls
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


def visual_cpp(tool: Path, flags: Sequence[str] = ("/O2", "/GS-")) -> Compile:
    """The compiler of this machine's Visual Studio, for candidates as C."""
    compiler = vet_tool(tool, frozenset({"cl.exe"}), (VISUAL_STUDIO,))

    def compile_one(source: str, folder: Path) -> Path:
        text, found = folder / "work.c", folder / "work.obj"
        text.write_text(source, encoding="utf-8")
        command = [str(compiler), "/nologo", "/c", *flags, f"/Fo{found}", str(text)]
        try:
            done = subprocess.run(command, cwd=folder, capture_output=True, timeout=60, shell=False)
        except subprocess.TimeoutExpired as error:
            raise CandidateError("the compiler gave no result") from error
        if done.returncode or not found.is_file():
            raise CandidateError(done.stdout.decode("utf-8", "replace")[-400:])
        return found

    return compile_one


@dataclass
class ZwordEmulateBackend:
    """`scratch` is a folder of this backend's own. `returns` is the size of the result in bits, 0
    for a function that returns nothing."""

    original: Code
    symbol: str
    parameters: Sequence[Parameter]
    compile: Compile
    scratch: Path
    callees: Sequence[Callee] = ()
    arch: str = "x86_64"
    returns: int = 32
    tool: Path = ZWORD_DEFAULT
    timeout_s: float = 60.0
    fills: tuple[Fill, ...] = ("zero", "junk")
    _objects: dict[str, Path] = field(default_factory=dict, repr=False)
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

    @cached_property
    def _jumps(self) -> dict[int, Targets]:
        """The indirect jumps of the original. Its file is only opened if it has any."""
        code, va, read = self.original.code, self.original.va, lambda place, size: None
        if not jumps_64(disassembled(ARCHES[self.arch], code, va), read):
            return {}
        try:
            code, read = self._memory()
        except FormatError as error:
            raise OracleError(f"the original's jump tables cannot be read: {error}") from error
        jumps = jumps_64(disassembled(ARCHES[self.arch], code, va), read)
        if unknown := [place for place, targets in jumps.items() if targets is None]:
            raise OracleError(f"nobody knows where the original's jump at {unknown[0]:#x} leads")
        return jumps

    def _memory(self) -> tuple[bytes, Read]:
        """The original's code as it is in memory, and what lies around it."""
        code, va = self.original.code, self.original.va
        if self._is_object:
            if self.arch != "x86_64":
                return code, lambda place, size: None
            record = load_object(self.original.path).slice_symbol(self.original.function)
            return linked_x64(record.raw_bytes[: len(code)], va, record.relocs)
        image = load_binary(self.original.path)

        def read(place: int, size: int) -> bytes | None:
            try:
                return image.read_va(place, size)
            except FormatError:
                return None

        return code, read

    @cached_property
    def _blocks(self) -> dict[int, int]:
        steps = []
        for row in disassembled(ARCHES[self.arch], self.original.code, self.original.va):
            if (targets := self._jumps.get(row.address)) is not None:
                steps.append(Step(row.address, targets, False))
                continue
            ends = row.group(capstone.CS_GRP_RET) or row.mnemonic in ("jmp", "b", "int3", "ud2", "udf")
            targets = ()
            if row.group(capstone.CS_GRP_JUMP) and row.operands and row.operands[-1].type == capstone.CS_OP_IMM:
                targets = (row.operands[-1].imm,)
            steps.append(Step(row.address, targets, not ends))
        return blocks_of(steps)

    def blocks(self) -> frozenset[int]:
        return frozenset(self._blocks.values())

    def reference(self, vectors: Sequence[Vector], fill: Fill) -> list[Trace]:
        names = {callee.original: callee for callee in self.callees}
        return self._run_all(self.original.path, self.original.function, vectors, fill, names)

    def candidate(self, source: str, vectors: Sequence[Vector], fill: Fill) -> list[Trace]:
        names = {callee.candidate: callee for callee in self.callees}
        return self._run_all(self._object(source), self.symbol, vectors, fill, names)

    def mutants(self, source: str) -> Sequence[Mutant]:
        return c_mutants(source, self.symbol)

    def identity(self, source: str) -> Hashable | None:
        """The object without the time in its header. An object that differs may still do the same."""
        data = self._object(source).read_bytes()
        return data[:4] + data[8:]

    def _object(self, source: str) -> Path:
        key = hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]
        if key not in self._objects:
            folder = self.scratch / key
            folder.mkdir(exist_ok=True)
            self._objects[key] = self.compile(source, folder)
        return self._objects[key]

    def _run_all(
        self, path: Path, function: str, vectors: Sequence[Vector], fill: Fill, names: Mapping[str, Callee]
    ) -> list[Trace]:
        def run(vector: Vector) -> Trace:
            key = path, function, vector.content, fill
            if key not in self._known:
                self._known[key] = self._run(path, function, vector, fill, names)
            return self._known[key]

        with ThreadPoolExecutor(WORKERS) as pool:
            return list(pool.map(run, vectors))

    def _run(
        self, path: Path, function: str, vector: Vector, fill: Fill, names: Mapping[str, Callee]
    ) -> Trace:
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
            return self._trace(emulate, names)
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
        done = subprocess.run(command, capture_output=True, timeout=self.timeout_s, env=env, shell=False)
        try:
            answer = json.loads(done.stdout.decode("utf-8", "replace"))
        except json.JSONDecodeError as error:
            said = done.stderr.decode("utf-8", "replace")[-300:]
            raise OracleError(f"zword gave code {done.returncode}: {said}") from error
        if "stop" not in answer:
            raise OracleError(f"zword did not run {function}: {str(answer)[:300]}")
        return answer

    def _trace(self, emulate: Callable[..., dict], names: Mapping[str, Callee]) -> Trace:
        """What one run gave. Anything that is not wholly known makes it a fault."""
        answer = emulate()
        stop, calls, memory = answer["stop"], answer["calls"], answer["memory_written"]
        ran = [int(row["at"], 16) for row in answer.get("trace", ())]
        blocks = frozenset(filter(None, map(self._blocks.get, ran)))
        if answer["status"] != "complete" or stop["reason"] != "returned":
            why = stop.get("why") or stop.get("instruction") or ""
            return Trace(blocks=blocks, fault=f"{stop['reason']} {why}".strip())
        if calls["truncated"] or memory["next_offset"] is not None:
            return Trace(blocks=blocks, fault="it did more than Zword lists")
        try:
            writes, _ = self._written(answer)
            made = self._calls(answer, emulate, names, bool(writes))
        except _NotKnown as error:
            return Trace(blocks=blocks, fault=str(error))
        found = answer["return"]
        value = int(found["rax" if "rax" in found else "x0"], 16)
        return Trace(value & ((1 << self.returns) - 1) if self.returns else None, writes, made, (), blocks)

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
        self, answer: dict, emulate: Callable[..., dict], names: Mapping[str, Callee], has_written: bool
    ) -> tuple[Call, ...]:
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
        for values, count in zip(given, self._when(answer, emulate) if given else ()):
            writes, own = {}, {}
            if count:
                before = emulate("--include-stack", limit=count)
                if before["instructions"] != count or before["memory_written"]["next_offset"] is not None:
                    raise _NotKnown("it did more before a call than Zword lists")
                writes, own = self._written(before)
            moments.append(Moment(values, writes, Stack(low, high, own, 8, "little")))
        return tuple(Call(name, *seen) for name, seen in zip(targets, seen_by_callees(moments)))

    @staticmethod
    def _when(answer: dict, emulate: Callable[..., dict]) -> list[int]:
        """How many instructions ran before each call."""
        total, rows = answer["instructions"], list(answer["trace"])
        while len(rows) < total and len(rows) < MAX_WINDOWS * MAX_TRACE:
            rows = [*emulate(limit=total - len(rows))["trace"], *rows]
        first, ran = total - len(rows), [int(row["at"], 16) for row in rows]
        found: list[int] = []
        for row in reversed(answer["calls"]["rows"]):  # the last ones are surely among the rows
            place = int(row["at"], 16)
            end = found[-1] - first if found else len(ran)
            at = next((at for at in range(end - 1, -1, -1) if ran[at] == place), None)
            if at is None:
                raise _NotKnown("it runs too long to see what its callees find")
            found.append(first + at)
        return found[::-1]


class _NotKnown(Exception):
    """A run did something that cannot be shown whole."""
