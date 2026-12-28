"""Functions of object files in `.a` archives, as something to compare a program's code with.

Each object is linked by itself to made-up addresses: every section and every name from outside gets
a place of its own. Then its functions are like those of a linked build, and the same comparison
holds for them: a field that a linker fills in must lead to one thing wherever the object's does.
A function with a field that is not understood is left out and counted, never compared in part.
"""
from __future__ import annotations

import os
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Sequence

from arch.mips_r5900 import constants, flow
from core.cleanroom import assert_clean_room_path
from formats.archive import MAGIC, archive_members
from formats.base import FormatError, SectionView, SymbolDef
from formats.elf import MAGIC as ELF_MAGIC, _ElfReader, stored_bytes
from formats.ps2 import MACH_5900
from symbols.ps2_library import FIELDS, HIGH, JUMP, LOW, Known, SymbolBuild, load_build

_SYMBOLS, _RELOCATIONS = 2, (4, 9)  # SHT_SYMTAB; SHT_RELA and SHT_REL
_OBJECT, _MACHINE = 1, 0x00FF0000  # ET_REL; the processor in e_flags
_BASE, _OUTSIDE, _STEP = 0x100000, 0x2000000, 0x10000
_LINKED = (JUMP, HIGH, LOW)
_NOP = 0


@dataclass(frozen=True, eq=False)
class ArchiveBuild:
    """The functions of one archive. `skipped` counts what it has and cannot be used, by reason."""

    name: str
    known: tuple[Known, ...]
    skipped: Counter[str] = field(default_factory=Counter)

    def functions(self) -> Iterable[Known]:
        return self.known


class _Object:
    """One object file, linked to made-up addresses."""

    def __init__(self, data: bytes, source: str) -> None:
        self.reader, self.source = _ElfReader(data, stored_bytes), source
        self.sections = self.reader.sections()
        tables = list(self.reader.tables(_SYMBOLS))
        self.symbols = self.reader.symbols(tables[0], self.sections) if tables else {}
        outside = [index for index, symbol in self.symbols.items() if not symbol.section]
        self.outside = {index: _OUTSIDE + _STEP * at for at, index in enumerate(outside)}
        self.bases, place = {}, _BASE
        for section in self.sections.values():
            align = max(section.alignment, 16)
            self.bases[section.index] = place = (place + align - 1) // align * align
            place += section.size
        if place > _OUTSIDE or _OUTSIDE + _STEP * len(outside) > 1 << 28:
            raise FormatError(f"{source} is too large")
        self.names: dict[int, set[str]] = defaultdict(set)
        for index, symbol in self.symbols.items():
            if symbol.name and symbol.storage_class != "section" and (symbol.section is None or self._is_function(symbol)):
                self.names[self._place(index)].add(symbol.name)

    def _is_function(self, symbol: SymbolDef) -> bool:
        """Assembler sources often do not say that a public name is a function. A name such as
        `.text` is the assembler's own."""
        section = self.sections.get(symbol.section_index)
        return bool(section and section.executable and symbol.name[:1] != "." and (symbol.is_function or symbol.storage_class == "external"))

    def _place(self, index: int) -> int:
        symbol = self.symbols[index]
        return self.bases[symbol.section_index] + symbol.offset if symbol.section else self.outside[index]

    def functions(self, skipped: Counter[str]) -> Iterator[Known]:
        for section in self.sections.values():
            if not section.executable or section.size < 4:
                continue
            words = list(struct.unpack_from(f"<{section.size // 4}I", section.data))
            linked, owners, strange = self._link(section, words)
            for start, end in self._bounds(section, words):
                if any(start <= at < end for at in strange):
                    skipped["functions with a field that is not supported"] += 1
                    continue
                known = self._known(section, words, linked, owners, start, end)
                if known.pairs is None:
                    skipped["functions with half an address"] += 1
                else:
                    yield known

    def _link(self, section: SectionView, words: list[int]) -> tuple[dict[int, str], dict[int, int], set[int]]:
        """Fill in the fields of a section. Returns the kind and the symbol of each, and the offsets
        of other fields."""
        linked: dict[int, str] = {}
        owners: dict[int, int] = {}
        strange: set[int] = set()
        for table in self.reader.tables(*_RELOCATIONS):
            if self.reader.headers[table].info != section.index:
                continue
            for offset, kind, index, addend in self.reader.in_section(self.reader.relocs(table), section):
                what = FIELDS.get(kind)
                if what not in _LINKED or offset % 4 or offset in linked or index not in self.symbols:
                    strange.add(offset)
                    continue
                value, linked[offset] = (self._place(index) + addend) & 0xFFFFFFFF, what
                owners[offset] = index
                if what == JUMP:
                    filled, mask = value >> 2, 0x03FFFFFF
                else:
                    filled, mask = value + 0x8000 >> 16 if what == HIGH else value, 0xFFFF
                words[offset // 4] = words[offset // 4] & ~mask | filled & mask
        return linked, owners, strange

    def _bounds(self, section: SectionView, words: Sequence[int]) -> Iterator[tuple[int, int]]:
        """Start and end of each function. One without a size goes on to the next one, without the
        `nop`s behind the delay slot of its last jump."""
        sizes: dict[int, int] = {}
        for symbol in self.symbols.values():
            if symbol.section_index == section.index and self._is_function(symbol):
                sizes[symbol.offset] = max(sizes.get(symbol.offset, 0), symbol.size)
        starts = sorted(sizes)
        for start, after in zip(starts, [*starts[1:], 4 * len(words)]):
            end = start + sizes[start]
            if not sizes[start]:
                last = max((at for at in range(start // 4, after // 4) if words[at] != _NOP), default=start // 4)
                has_slot = last > start // 4 and flow(words[last - 1]) in ("return", "jump", "goto", "computed")
                end = min(4 * last + (4 if has_slot else 8), after)
            if start % 4 == end % 4 == 0 and start < end <= 4 * len(words):
                yield start, end

    def _known(
        self, section: SectionView, words: Sequence[int], linked: dict[int, str], owners: dict[int, int],
        start: int, end: int,
    ) -> Known:  # fmt: skip
        base = self.bases[section.index]
        fields = {at - start: kind for at, kind in linked.items() if start <= at < end}
        calls = {at: frozenset(names) for at, kind in fields.items() if kind == JUMP
                 if (names := self.names.get((words[(start + at) // 4] & 0x03FFFFFF) << 2))}  # fmt: skip
        code = tuple(words[start // 4 : end // 4])
        pairs = _pairs(code, fields, {at: owners[start + at] for at in fields})
        return Known(frozenset(self.names[base + start]), base + start, code, fields, calls, self.source, pairs)


def _pairs(words: Sequence[int], fields: dict[int, str], owners: dict[int, int]) -> tuple[tuple[int, int], ...] | None:
    """The upper and the lower halves that belong together: those of one symbol, by what the code
    does with the register, then by the register's number, then by distance. Every half has to have
    another one; None if one is alone."""
    halves = {kind: [at for at, what in fields.items() if what == kind] for kind in (HIGH, LOW)}
    found = {(pair.high, pair.low) for pair in constants(list(words))
             if (fields.get(pair.high), fields.get(pair.low)) == (HIGH, LOW) and owners[pair.high] == owners[pair.low]}  # fmt: skip
    for kind, side, other in ((LOW, 1, HIGH), (HIGH, 0, LOW)):
        paired = {pair[side] for pair in found}
        for at in halves[kind]:
            if at in paired:
                continue

            def distance(place: int) -> tuple[bool, bool, int]:
                high, low = (at, place) if kind == HIGH else (place, at)
                same = words[high // 4] >> 16 & 31 == words[low // 4] >> 21 & 31
                return not same, high > low, abs(high - low)

            fitting = [place for place in halves[other] if owners[place] == owners[at]]
            if not fitting:
                return None
            best = min(fitting, key=distance)
            found.add((at, best) if kind == HIGH else (best, at))
    return tuple(sorted(found))


def parse_archive(data: bytes, name: str) -> ArchiveBuild:
    found: list[Known] = []
    skipped: Counter[str] = Counter()
    for member, content in archive_members(data):
        if not content.startswith(ELF_MAGIC):
            skipped["members that are no objects"] += 1
            continue
        try:
            kind, machine, flags = *struct.unpack_from("<2H", content, 16), struct.unpack_from("<I", content, 36)[0]
            if (kind, machine, content[4], flags & _MACHINE) != (_OBJECT, 8, 1, MACH_5900):
                skipped["objects for another processor"] += 1
                continue
            found += _Object(content, name).functions(skipped)
        except (struct.error, ValueError, IndexError, KeyError) as error:
            raise FormatError(f"{name}({member}): {error}") from error
    if not found:
        raise FormatError(f"{name} has no functions for the PlayStation 2: it cannot name any")
    return ArchiveBuild(name, tuple(found), skipped)


def load_library(path: str | os.PathLike[str]) -> list[SymbolBuild | ArchiveBuild]:
    """What can name functions: a program with symbols, an archive, or the archives of a folder. In a
    folder, empty files and archives for other processors are left out."""
    source = assert_clean_room_path(path)
    if not source.is_dir():
        with source.open("rb") as file:
            is_archive = file.read(len(MAGIC)) == MAGIC or source.suffix.lower() == ".a"
        return [parse_archive(source.read_bytes(), source.name) if is_archive else load_build(source)]
    found = [parse_archive(data, file.name) for file in sorted(source.glob("*.a"))
             if (data := Path(file).read_bytes()) and _has_objects(data)]  # fmt: skip
    if not found:
        raise FormatError(f"{source.name} has no archive for the PlayStation 2")
    return found


def _has_objects(data: bytes) -> bool:
    return any(content.startswith(ELF_MAGIC) and len(content) >= 52
               and struct.unpack_from("<I", content, 36)[0] & _MACHINE == MACH_5900
               for _, content in archive_members(data))  # fmt: skip
