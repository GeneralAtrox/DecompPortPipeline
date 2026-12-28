"""What a function refers to, in terms that do not depend on the processor or the compiler.

The same source gives the same strings, unusual numbers and calls on every system, though its
code looks different. `FunctionFacts` holds these. One extractor for each instruction set fills
them in; `gather` picks it.
"""
from __future__ import annotations

import hashlib
import struct
from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Iterable, Mapping, Protocol, Sequence

from formats.base import BinaryImage, FormatError
from symbols.readers.rtti import Memory, extract_rtti

MIN_STRING = 4
_PLAIN_FLOATS = frozenset({0x00000000, 0x3F800000, 0xBF800000, 0x3F000000, 0x40000000})


@dataclass(frozen=True, slots=True)
class FunctionFacts:
    """`calls` are the targets of direct calls in code order, repeats included. `floats` holds the
    bits of constants as single precision, so 0.1 and 0.1f are the same. `digest` is of the code
    without addresses, and only means something between programs for the same processor. `leaf` says
    what a trivial function does, such as `const 0` or `get 24`, and is empty for any other."""

    va: int
    size: int
    strings: tuple[str, ...] = ()
    floats: tuple[int, ...] = ()
    ints: tuple[int, ...] = ()
    calls: tuple[int, ...] = ()
    pointers: tuple[int, ...] = ()  # functions whose address is taken
    digest: str = ""
    leaf: str = ""


@dataclass(frozen=True, eq=False)
class ProgramFacts:
    """`vtables` maps a class name to the tables of its subobjects, by their offset."""

    build_id: str
    arch: str
    functions: Mapping[int, FunctionFacts]
    vtables: Mapping[str, Mapping[int, tuple[int, ...]]] = field(default_factory=dict)


@dataclass
class Notes:
    """What an extractor finds in one function, sorted out by what each address holds."""

    memory: Memory
    starts: Mapping[int, int]
    strings: list[str] = field(default_factory=list)
    floats: list[int] = field(default_factory=list)
    ints: list[int] = field(default_factory=list)
    calls: list[int] = field(default_factory=list)
    pointers: list[int] = field(default_factory=list)
    shape: list[str] = field(default_factory=list)
    leaf: str = ""

    def address(self, va: int) -> bool:
        """Note an address that the code takes. False if it is none of the program's."""
        if va in self.starts:
            self.pointers.append(va)
            return True
        text = self.memory.string(va)  # CodeWarrior for the Mac keeps constants beside the code
        if text is not None and len(text) >= MIN_STRING:
            self.strings.append(text)
            return True
        return self.memory.number(va, 1) is not None

    def number(self, value: int) -> None:
        """Note a constant in the code. One that is a likely float is passed as a float too."""
        value &= 0xFFFFFFFF
        if value >= 0xFFFF0000:
            value -= 0x100000000
        if abs(value) >= 0x100:
            self.ints.append(value)
        if 0x36000000 <= value & 0x7FFFFFFF <= 0x4B800000 and value & 0xFFFF == 0:
            self.float_bits(value & 0xFFFFFFFF)

    def float_bits(self, bits: int) -> None:
        if bits not in _PLAIN_FLOATS and bits & 0x7F800000 not in (0, 0x7F800000):
            self.floats.append(bits)

    def load_float(self, va: int, width: int) -> None:
        """Note the constant at `va`, 4 or 8 bytes wide."""
        raw = self.memory.number(va, width)
        if raw is None:
            return
        if width == 8:
            value = struct.unpack("<d", raw.to_bytes(8, "little"))[0]
            try:
                raw = struct.unpack("<I", struct.pack("<f", value))[0]
            except OverflowError:
                return
        self.float_bits(raw)


class Extractor(Protocol):
    def __call__(self, code: bytes, va: int, notes: Notes) -> None: ...


def _extractor(memory: Memory, toc: Mapping[int, int]) -> Extractor:
    arch = memory.image.arch
    if arch == "x86_32":
        from symbols.facts_x86 import read_x86

        return read_x86
    if arch.startswith("ppc") and "64" not in arch:
        from symbols.facts_ppc import ppc_reader

        return ppc_reader(memory, toc)
    if arch in ("sh4_le", "sh4"):
        from symbols.facts_sh4 import read_sh4

        return read_sh4
    raise FormatError(f"no facts can be read from {arch} code")


def gather(
    image: BinaryImage,
    bounds: Iterable[tuple[int, int]],
    *,
    registers: Mapping[int, int] | None = None,
) -> ProgramFacts:
    """Facts of each function in `bounds`, given as (address, size). `registers` are those that
    keep one value throughout: r2 on the Mac, r2 and r13 on the GameCube."""
    memory = Memory(image)
    sizes = dict(bounds)
    read = _extractor(memory, registers or {})
    found = {}
    for va, size in sorted(sizes.items()):
        notes = Notes(memory, sizes)
        read(image.read_va(va, size), va, notes)
        found[va] = FunctionFacts(
            va,
            size,
            tuple(notes.strings),
            tuple(notes.floats),
            tuple(notes.ints),
            tuple(notes.calls),
            tuple(notes.pointers),
            hashlib.sha256("\n".join(notes.shape).encode()).hexdigest() if notes.shape else "",
            notes.leaf,
        )
    tables: dict[str, dict[int, tuple[int, ...]]] = {}
    doubled = set()
    for table in extract_rtti(image).vtables:
        own = tables.setdefault(table.class_name, {})
        if own.setdefault(table.offset, table.slots) != table.slots:
            doubled.add(table.class_name)  # two classes with one name, or a table during creation
    vtables = {name: own for name, own in tables.items() if name not in doubled}
    return ProgramFacts(image.build_id, image.arch, found, vtables)


def function_bounds(image: BinaryImage, starts: Sequence[int]) -> list[tuple[int, int]]:
    """Each function runs to the next start or to the end of its section."""
    ordered, found = sorted(set(starts)), []
    for section in image.sections:
        if not section.executable:
            continue
        end = section.va + section.size
        first, last = (bisect_right(ordered, at - 1) for at in (section.va, end))
        inside = [*ordered[first:last], end]
        found += [(va, after - va) for va, after in zip(inside, inside[1:])]
    return found
