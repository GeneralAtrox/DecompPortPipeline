"""An oracle for the GameCube's PowerPC: the original's code, as it lies in the program, and the code
that CodeWarrior makes of a candidate are both worked out by `modes.ppc_model`. Neither is started.
"""
from __future__ import annotations

import hashlib
import struct
from collections.abc import Callable, Hashable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property

from core.schema import RelocSite, SliceRecord
from formats import FormatError, ObjectUnit
from formats.base import BinaryImage
from modes.mode_c.jump_tables import Read, ppc_jumps
from modes.mode_c.blocks import Step, blocks_of
from modes.mode_c.memory import Moment, Stack, seen_by_callees
from modes.mode_c.mutants import Mutant, c_mutants
from modes.mode_c.oracle import CandidateError, Fill, OracleError
from modes.mode_c.vectors import Call, Parameter, Trace, Vector, junk, make_vectors
from modes.mode_c.ppc_model import HELPER, MASK, Fault, Processor, Text

ARCH = "ppc_32_be"
_STACK, _FRAME = 0x7F000000, 0x4000  # where the caller's frame starts, and how deep a stack may go
_BUFFERS, _GAP = 0x71000000, 0x1000
_POOL = 0x72000000  # constants of the candidate's own object
_KEPT = (1, 2, *range(13, 32))
_BRANCH = "R_PPC_REL24"

# Compiles a candidate, or raises CandidateError.
Compile = Callable[[str], ObjectUnit]


@dataclass(frozen=True)
class PpcFunction:
    """The original. `names` are the known addresses of its program, `registers` its r2 and r13."""

    image: BinaryImage
    va: int
    size: int
    names: Mapping[str, int]
    registers: Mapping[int, int] = field(default_factory=dict)


def _words(code: bytes) -> tuple[int, ...]:
    return struct.unpack(f">{len(code) // 4}I", code[: len(code) & ~3])


def _blocks_in(text: Text) -> dict[int, int]:
    return blocks_of([Step(at, *text.step(at)) for at in range(text.va, text.end, 4)])


class _Memory:
    """What one run reads and writes: the arguments, a stack, and the program itself."""

    def __init__(self, vector: Vector, fill: Fill, image: BinaryImage, pool: bytes) -> None:
        self.arguments, self.buffers = [], []
        at = _BUFFERS
        for value in vector.arguments:
            if isinstance(value, bytes):
                self.buffers.append((f"arg{len(self.arguments)}", at, bytearray(value)))
                self.arguments.append(at)
                at += (len(value) + _GAP) // _GAP * _GAP
            else:
                self.arguments.append(value & MASK)
        self.stack = bytearray(junk(_FRAME) if fill == "junk" else _FRAME) + bytearray(8)
        self.image, self.pool = image, pool
        self.writes: dict[tuple[str, int], int] = {}
        self.locals: dict[int, int] = {}  # what lies on the stack by address, saved registers aside

    def _home(self, place: int, size: int) -> tuple[str, bytearray, int] | None:
        homes = [*self.buffers, ("", _STACK - _FRAME, self.stack)]
        for name, start, data in homes:
            if start <= place and place + size <= start + len(data):
                return name, data, place - start
        return None

    def read(self, place: int, size: int) -> int:
        if place % size:
            raise Fault(f"a read of {size} bytes at the odd address {place:#x}")
        if home := self._home(place, size):
            _, data, at = home
            return int.from_bytes(data[at : at + size], "big")
        if _POOL <= place and place + size <= _POOL + len(self.pool):
            return int.from_bytes(self.pool[place - _POOL : place - _POOL + size], "big")
        try:
            data = bytearray(self.image.read_va(place, size))
        except FormatError:
            raise Fault(f"a read at {place:#x}, where nothing is") from None
        for at in range(size):
            data[at] = self.writes.get(("ram", place + at), data[at])
        return int.from_bytes(data, "big")

    def moment(self, arguments: Sequence[int]) -> Moment:
        stack = Stack(_STACK - _FRAME, _STACK, dict(self.locals), 4, "big")
        return Moment(tuple(arguments), dict(self.writes), stack)

    def write(self, place: int, size: int, value: int, is_saved: bool = False) -> None:
        if place % size:
            raise Fault(f"a write of {size} bytes at the odd address {place:#x}")
        raw = value.to_bytes(size, "big")
        if home := self._home(place, size):
            name, data, at = home
            data[at : at + size] = raw
            for index, byte in enumerate(raw):
                if name:
                    self.writes[name, at + index] = byte
                elif is_saved:
                    self.locals.pop(place + index, None)
                else:
                    self.locals[place + index] = byte
            return
        try:
            self.image.read_va(place, size)
        except FormatError:
            raise Fault(f"a write at {place:#x}, where nothing is") from None
        self.writes |= {("ram", place + index): byte for index, byte in enumerate(raw)}


class _Pool:
    """The constants of a candidate's own object, jump tables among them, at the addresses that they
    get. The candidate itself lies at `va`."""

    def __init__(self, va: int, names: Mapping[str, int]) -> None:
        self.va, self.names = va, names
        self.data = bytearray()
        self.places: dict[tuple, int] = {}

    def place(self, reloc: RelocSite) -> int:
        """The address that a reference leads to."""
        if reloc.target_kind == "self":
            return self.va + reloc.addend
        data = reloc.target_const_bytes
        if data is None:
            if reloc.target_name not in self.names:
                raise CandidateError(f"the original's program has no {reloc.target_name}")
            return self.names[reloc.target_name] + reloc.addend
        key = data, reloc.target_relocs  # the fields of a jump table are 0 in its bytes
        if key not in self.places:
            start = len(self.data)
            self.places[key] = _POOL + start
            self.data += data.ljust((len(data) + 7) & ~7, b"\0")
            for inner in reloc.target_relocs:
                if inner.kind != "R_PPC_ADDR32":
                    raise CandidateError(f"a reference of the kind {inner.kind} among constants")
                struct.pack_into(">I", self.data, start + inner.offset, self.place(inner) & MASK)
        return self.places[key] + reloc.addend


@dataclass
class PpcOracleBackend:
    """`callees` maps the name of each function that may be called to its number of arguments. A call
    of any other is a fault. `returns` is the size of the result in bits, 0 for none."""

    original: PpcFunction
    symbol: str
    parameters: Sequence[Parameter]
    compile: Compile
    callees: Mapping[str, int] = field(default_factory=dict)
    returns: int = 32
    fills: tuple[Fill, ...] = ("zero", "junk")
    _made: dict[str, tuple[Text, bytes, dict[int, int], Hashable]] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if self.original.image.arch != ARCH:
            raise ValueError(f"this oracle is for {ARCH}, not {self.original.image.arch}")
        if len(self.parameters) > 8 or self.returns not in (0, 8, 16, 32):
            raise ValueError("only arguments and results in registers are known here")

    def vectors(self) -> Sequence[Vector]:
        return make_vectors(self.parameters, tuple(self.callees))

    @cached_property
    def _text(self) -> Text:
        one = self.original
        words = _words(one.image.read_va(one.va, one.size))
        at = {va: name for name, va in one.names.items() if name in self.callees or HELPER.fullmatch(name)}
        text = Text(one.va, words, {})
        calls = {}
        for index, word in enumerate(words):
            place = one.va + 4 * index
            target = place + ((word & 0x03FFFFFC) ^ 0x02000000) - 0x02000000
            if word >> 26 == 18 and not one.va <= target < text.end and target in at:
                calls[place] = at[target]
        return Text(one.va, words, calls, {}, self._jumps(words, self._constant, "original"))

    def _jumps(self, words: Sequence[int], read: Read, whose: str) -> dict[int, tuple[int, ...]]:
        jumps = ppc_jumps(self.original.va, words, read, self.original.registers)
        if unknown := [place for place, targets in jumps.items() if targets is None]:
            raise OracleError(f"nobody knows where the {whose}'s jump at {unknown[0]:#x} leads")
        return jumps

    def _constant(self, place: int, size: int) -> bytes | None:
        try:
            return self.original.image.read_va(place, size)
        except FormatError:
            return None

    @cached_property
    def _blocks(self) -> dict[int, int]:
        return _blocks_in(self._text)

    def blocks(self) -> frozenset[int]:
        return frozenset(self._blocks.values())

    def reference(self, vectors: Sequence[Vector], fill: Fill) -> list[Trace]:
        return [self._run(self._text, b"", vector, fill, self._blocks) for vector in vectors]

    def candidate(self, source: str, vectors: Sequence[Vector], fill: Fill) -> list[Trace]:
        text, pool, blocks, _ = self._candidate(source)
        return [self._run(text, pool, vector, fill, blocks) for vector in vectors]

    def mutants(self, source: str) -> Sequence[Mutant]:
        return c_mutants(source, self.symbol)

    def identity(self, source: str) -> Hashable | None:
        return self._candidate(source)[-1]

    def _candidate(self, source: str) -> tuple[Text, bytes, dict[int, int], Hashable]:
        key = hashlib.sha256(source.encode("utf-8", "surrogateescape")).hexdigest()
        if key not in self._made:
            try:
                record = self.compile(source).slice_symbol(self.symbol)
            except FormatError as error:
                raise CandidateError(str(error)) from error
            text, pool = self._linked(record)
            self._made[key] = text, pool, _blocks_in(text), (record.raw_bytes, record.relocs)
        return self._made[key]

    def _linked(self, record: SliceRecord) -> tuple[Text, bytes]:
        """The candidate's code with the addresses that the original's program has."""
        va, words = self.original.va, list(_words(record.raw_bytes))
        calls, places, pool = {}, {}, _Pool(va, self.original.names)
        for reloc in record.relocs:
            index = reloc.offset // 4
            if reloc.kind == _BRANCH:
                calls[va + 4 * index] = reloc.target_name
                continue
            target = pool.place(reloc)
            if reloc.kind == "R_PPC_EMB_SDA21":
                places[va + 4 * index] = target & MASK
                continue
            halves = {"R_PPC_ADDR16_LO": target, "R_PPC_ADDR16_HI": target >> 16,
                      "R_PPC_ADDR16_HA": (target + 0x8000) >> 16}  # fmt: skip
            if reloc.kind not in halves:
                raise CandidateError(f"a reference of the kind {reloc.kind}")
            words[index] = words[index] & 0xFFFF0000 | halves[reloc.kind] & 0xFFFF
        data = bytes(pool.data)

        def read(place: int, size: int) -> bytes | None:
            at = place - _POOL
            return data[at : at + size] if 0 <= at <= len(data) - size else self._constant(place, size)

        try:
            jumps = self._jumps(words, read, "candidate")
        except OracleError as error:
            raise CandidateError(str(error)) from error
        return Text(va, tuple(words), calls, places, jumps), data

    def _run(
        self, text: Text, pool: bytes, vector: Vector, fill: Fill, blocks: Mapping[int, int]
    ) -> Trace:
        memory, results, made = _Memory(vector, fill, self.original.image, pool), dict(vector.results), []

        def call(name: str, registers: list[int]) -> int:
            if name not in self.callees:
                raise Fault(f"a call of {name}, which was not described")
            made.append((name, memory.moment(registers[: self.callees[name]])))
            return results[name]

        noise = _words(junk(4 * 66)) if fill == "junk" else (0,) * 66
        registers = {1: _STACK, **self.original.registers}
        registers |= {3 + at: value for at, value in enumerate(memory.arguments)}
        cpu = Processor(text, memory.read, memory.write, call, registers, noise.__getitem__)
        before, fault = [cpu.r[number] for number in _KEPT], None
        try:
            cpu.run()
            if changed := [n for n, old in zip(_KEPT, before) if cpu.r[n] != old]:
                fault = f"it does not give back {', '.join(f'r{n}' for n in changed)}"
        except Fault as error:
            fault = str(error)
        hit = frozenset(blocks[at] for at in cpu.visited if at in blocks)
        if fault is None and (unseen := cpu.visited - blocks.keys()):
            fault = f"it comes to {min(unseen):#x}, which is in no known block"
        value = cpu.r[3] & ((1 << self.returns) - 1) if self.returns else None
        seen = seen_by_callees([moment for _, moment in made])
        calls = tuple(Call(name, *what) for (name, _), what in zip(made, seen))
        return Trace(value, memory.writes, calls, (), hit, fault)
