"""Functions of builds with symbols, as something to compare other code with.

Every field that the linker filled in is known from the build's relocations. Two copies of a
function agree if all other bits are equal and if the linked fields make sense: the same address in
one is always the same address in the other, and a place inside the function stays where it is.
"""
from __future__ import annotations

import os
import struct
from collections import defaultdict
from dataclasses import dataclass
from functools import cached_property
from typing import Iterable, NamedTuple

from arch.mips_r5900 import GP, MEMORY, constants, jump_target, low16
from core.cleanroom import assert_clean_room_path
from formats.base import BinaryImage, FormatError, c_string
from formats.elf import parse_elf_image, stored_bytes, _ElfReader
from formats.ps2 import Ps2Part, Ps2Program, parse_program
from symbols.ps2.functions import Ps2Function

JUMP, HIGH, LOW, SMALL = "jump", "high", "low", "gp"
FIELDS = {
    "R_MIPS_26": JUMP, "R_MIPS_HI16": HIGH, "R_MIPS_LO16": LOW, "R_MIPS_GPREL16": SMALL, "R_MIPS_LITERAL": SMALL,
}  # fmt: skip
_MASKS = {JUMP: 0x03FFFFFF, HIGH: 0xFFFF, LOW: 0xFFFF, SMALL: 0xFFFF}
_RELOCATIONS = 9  # SHT_REL
_MEMORY = 0x2000000  # the size of the main memory


class Known(NamedTuple):
    """A function of a build with symbols. `linked` has the kind of each field that was filled in, by
    offset; `calls` has the names of what it calls, by offset. `pairs` has the offsets of the two
    halves of each address where relocations say which belong together; else the code is asked."""

    names: frozenset[str]
    start: int
    words: tuple[int, ...]
    linked: dict[int, str]
    calls: dict[int, frozenset[str]]
    source: str
    pairs: tuple[tuple[int, int], ...] | None = None

    @property
    def fixed(self) -> int:
        """How many instructions say something: those that are not nops and have no linked field."""
        return sum(bool(word) and 4 * at not in self.linked for at, word in enumerate(self.words))


@dataclass(frozen=True, eq=False)
class SymbolBuild:
    """A program whose symbol table and relocations are kept."""

    name: str
    part: Ps2Part
    image: BinaryImage
    linked: dict[int, str]

    @cached_property
    def names(self) -> dict[int, frozenset[str]]:
        found: dict[int, set[str]] = defaultdict(set)
        for symbol in self.image.symbols:
            if symbol.is_function and symbol.name:
                found[symbol.va].add(symbol.name.strip())
        return {va: frozenset(names) for va, names in found.items()}

    @cached_property
    def sizes(self) -> dict[int, int]:
        sizes: dict[int, int] = {}
        for symbol in self.image.symbols:
            if symbol.is_function and symbol.size:
                sizes[symbol.va] = max(sizes.get(symbol.va, 0), symbol.size)
        return sizes

    def function(self, va: int) -> Known:
        words = tuple(self.part.words(va, va + self.sizes[va]))
        linked = {at: self.linked[va + at] for at in range(0, 4 * len(words), 4) if va + at in self.linked}
        calls = {at: names for at, kind in linked.items() if kind == JUMP
                 if (names := self.names.get(jump_target(words[at // 4], va + at)))}  # fmt: skip
        return Known(self.names[va], va, words, linked, calls, self.name)

    def functions(self) -> Iterable[Known]:
        return (self.function(va) for va in sorted(self.sizes))


def load_build(path: str | os.PathLike[str], name: str = "") -> SymbolBuild:
    source = assert_clean_room_path(path)
    data = source.read_bytes()
    try:
        reader, image = _ElfReader(data, stored_bytes), parse_elf_image(data, source.name)
        main = parse_program(data, source=source.name).main
        names = reader.content(reader.header.e_shstrndx)
        linked = {
            va: FIELDS[kind]
            for table in reader.tables(_RELOCATIONS)
            if c_string(names, reader.headers[table].name_offset, "section name").startswith(".rel")
            for va, kind, *_ in reader.relocs(table) if kind in FIELDS
        }  # fmt: skip
    except (struct.error, ValueError) as error:
        raise FormatError(f"{source.name}: {error}") from error
    if not any(symbol.is_function and symbol.size for symbol in image.symbols) or not linked:
        raise FormatError(f"{source.name} has no symbols or no relocations: it cannot name functions")
    return SymbolBuild(name or source.name, main, image, linked)


def without_symbols(program: Ps2Program, functions: Iterable[Ps2Function], source: str) -> list[Known]:
    """The functions of a program that has no relocations, to find the same code in another one. What
    points into the program is taken as linked. Their only name is their place."""
    found = []
    for function in functions:
        part = program.part(function.part)
        words = tuple(part.words(function.start, function.end))
        linked = {4 * at: JUMP for at, word in enumerate(words) if word >> 26 in (2, 3)}
        linked.update({4 * at: SMALL for at, word in enumerate(words)
                       if word >> 21 & 31 == GP and (word >> 26 in MEMORY or word >> 26 == 9)})  # fmt: skip
        for pair in constants(list(words)):
            if program.main.va <= pair.value < _MEMORY and words[pair.low // 4] >> 26 != 13:
                linked.update({pair.high: HIGH, pair.low: LOW})
        name = frozenset((f"{function.part}:{function.start:#x}",))
        found.append(Known(name, function.start, words, linked, {}, source))
    return found


def outline(words: Iterable[int]) -> bytes:
    """What stays the same wherever the linker puts a function: to find candidates, not to decide."""
    kept = []
    for word in words:
        op = word >> 26
        if op in (2, 3):
            word &= ~0x03FFFFFF
        elif op == 15 or op in MEMORY or op in (8, 9, 24, 25):
            word &= ~0xFFFF
        kept.append(word)
    return struct.pack(f"<{len(kept)}I", *kept)


def _addresses(words: tuple[int, ...], start: int, known: Known) -> dict[tuple[int, int], tuple[str, int]]:
    """What each linked field points to: (space, address) by offset. A low half is read with the
    `lui` it belongs to, and has the offsets of both; offsets from `$gp` are a space of their own."""
    linked = known.linked
    found = {(at, at): ("code", jump_target(words[at // 4], start + at)) for at, kind in linked.items() if kind == JUMP}
    if known.pairs is None:
        for pair in constants(list(words)):
            if linked.get(pair.high) == HIGH and linked.get(pair.low) == LOW:
                found[pair.low, pair.low] = ("data", pair.value)
    else:
        for high, low in known.pairs:
            value = (words[high // 4] << 16) + low16(words[low // 4])
            found[low, high] = ("data", value & 0xFFFFFFFF)
    for at, kind in linked.items():
        if kind == SMALL:
            found[at, at] = ("gp", words[at // 4] & 0xFFFF)
    return found


def difference(known: Known, words: tuple[int, ...], start: int, gp: tuple[int, int] = (0, 0)) -> str:
    """Why `words` at `start` are not the known function; "" if they are. Nothing linked is passed
    over: each such field must point to the same thing wherever the known one does."""
    if len(words) != len(known.words):
        return f"{4 * len(words)} bytes for {4 * len(known.words)}"
    for at, (ours, theirs) in enumerate(zip(known.words, words)):
        kind = known.linked.get(4 * at)
        if (ours ^ theirs) & ~(_MASKS[kind] if kind else 0):
            return f"another instruction at +{4 * at:#x}"
        if kind == SMALL and theirs >> 21 & 31 != GP:
            return f"no offset from $gp at +{4 * at:#x}"
    ours, theirs = (_addresses(w, s, known) for w, s in ((known.words, known.start), (words, start)))
    forth: dict[tuple[str, int], tuple[str, int]] = {}
    back: dict[tuple[str, int], tuple[str, int]] = {}
    size = 4 * len(words)
    for key, place in ours.items():
        at, other = key[0], theirs.get(key)
        if other is None:
            return f"the address at +{at:#x} is not one"
        inside = place[0] == "code" and 0 <= place[1] - known.start < size
        if inside != (other[0] == "code" and 0 <= other[1] - start < size):
            return f"a jump leaves the function at +{at:#x}"
        if inside and place[1] - known.start != other[1] - start:
            return f"a jump inside goes elsewhere at +{at:#x}"
        if forth.setdefault(place, other) != other or back.setdefault(other, place) != place:
            return f"the address at +{at:#x} does not fit another one"
    return ""
