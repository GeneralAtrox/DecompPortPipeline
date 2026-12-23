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
from modes.mode_c_blocks import Step, blocks_of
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
_ON_STACK = 0x7FEF_0000_0000  # stands for any address on the stack, which two frames lay out apart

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

    def __post_init__(self) -> None:
        if self.arch not in ARCHES:
            raise ValueError(f"Zword cannot emulate {self.arch}; it can {', '.join(ARCHES)}")
        self.tool = vet_tool(self.tool, ZWORD_NAMES)
        path = assert_clean_room_path(self.original.path)
        with open(path, "rb") as handle:
            is_object = handle.read(2) in _OBJECTS
        if not is_object:
            vet_binary(path)
        self.scratch.mkdir(parents=True, exist_ok=True)

    def vectors(self) -> Sequence[Vector]:
        return make_vectors(self.parameters, [callee.original for callee in self.callees])

    @cached_property
    def _blocks(self) -> dict[int, int]:
        reader = capstone.Cs(*ARCHES[self.arch])
        reader.detail = True
        steps = []
        for row in reader.disasm(self.original.code, self.original.va):
            ends = row.group(capstone.CS_GRP_RET) or row.mnemonic in ("jmp", "b", "br", "int3", "ud2", "udf")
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
        command = [
            str(self.tool), "emulate", str(path), function, "--store", str(self.scratch / "store"),
            "--budget-ms", str(int(self.timeout_s * 500)), "--trace", str(MAX_TRACE),
            "--max-instructions", str(MAX_INSTRUCTIONS), "--limit", str(MAX_ROWS),
        ]  # fmt: skip
        for value in vector.arguments:
            command += ["--arg", f"hex:{value.hex()}" if isinstance(value, bytes) else str(value)]
        results = dict(vector.results)
        for name, callee in names.items():
            command += ["--stub", f"{name}={results[callee.original]}"]
        if fill == "junk":
            command += ["--patch", f"{_STACK_ENTRY - _STACK_JUNK:#x}={junk(_STACK_JUNK).hex()}"]
        env = os.environ | {"ZWORD_STATE_DIR": str(self.scratch / "state")}
        env.pop("ZWORD_SYMBOL_PATH", None)
        try:
            done = subprocess.run(
                command, capture_output=True, timeout=self.timeout_s, env=env, shell=False
            )
        except subprocess.TimeoutExpired:
            return Trace(fault=f"no end after {self.timeout_s:g} s")
        try:
            answer = json.loads(done.stdout.decode("utf-8", "replace"))
        except json.JSONDecodeError as error:
            said = done.stderr.decode("utf-8", "replace")[-300:]
            raise OracleError(f"zword gave code {done.returncode}: {said}") from error
        if "stop" not in answer:
            raise OracleError(f"zword did not run {function}: {str(answer)[:300]}")
        return self._trace(answer, names)

    def _trace(self, answer: dict, names: Mapping[str, Callee]) -> Trace:
        """What one run gave. Anything that is not wholly known makes it a fault."""
        stop, calls, memory = answer["stop"], answer["calls"], answer["memory_written"]
        rows = answer.get("trace", ())
        blocks = frozenset(filter(None, (self._blocks.get(int(row["at"], 16)) for row in rows)))
        if answer["status"] != "complete" or stop["reason"] != "returned":
            why = stop.get("why") or stop.get("instruction") or ""
            return Trace(blocks=blocks, fault=f"{stop['reason']} {why}".strip())
        if calls["truncated"] or memory["next_offset"] is not None:
            return Trace(blocks=blocks, fault="it did more than Zword lists")
        buffers = [
            (f"arg{row['index'] - 1}", int(row["value"], 16), row["buffer"]["size"])
            for row in answer["entry"]["arguments"]
            if "buffer" in row
        ]
        writes = {}
        for part in memory["ranges"]:
            start, data = int(part["address"], 16), bytes.fromhex(part["bytes"])
            home = next((b for b in buffers if b[1] <= start and start + len(data) <= b[1] + b[2]), None)
            if home is None or len(data) != part["length"]:
                return Trace(blocks=blocks, fault=f"a write at {start:#x}, which is no argument's")
            writes |= {(home[0], start - home[1] + at): byte for at, byte in enumerate(data)}
        made = []
        for row in calls["rows"]:
            callee = names.get(row["name"])
            if callee is None or callee.arity > len(row["arguments"]):
                return Trace(blocks=blocks, fault=f"a call of {row['name']}, which was not described")
            values = (int(value, 16) for value in row["arguments"][: callee.arity])
            made.append(Call(callee.original, tuple(map(_without_frame, values))))
        value = int(answer["return"]["rax"], 16) & ((1 << self.returns) - 1) if self.returns else None
        return Trace(value, writes, tuple(made), (), blocks)


def _without_frame(value: int) -> int:
    return _ON_STACK if _STACK - _STACK_SIZE <= value <= _STACK else value
