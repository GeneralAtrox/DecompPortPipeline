"""Compiled Xbox 360 code in one form, whether it comes from an object or from a DLL that the
linker generated from a /GL object: the bytes of a function, and where each relocated field leads.
"""
from __future__ import annotations

import bisect
import re
import struct
from collections import defaultdict
from dataclasses import dataclass, replace
from functools import cached_property
from typing import Iterable, Mapping

from core.schema import RelocSite
from formats.base import FormatError, SectionView, SymbolDef
from formats.coff_ppc import ADDR32, REFHI, REFLO, REFLO_DS, REL14, REL24, DS_OPCODES, split_address
from formats.object_unit import ObjectUnit
from formats.xenon_pdata import PdataEntry, decode_info
from formats.xenon_pe import HIGH_ADJUSTED, WORD, base_relocations, parse_xenon_pe
from matching.x360_flow import signed

_FUNCLET = re.compile(r"__(?:catch|unwind)\$|\$[MLN]")
_PDATA, _TLS = ".pdata", ".tls$"
POOL = "__pool@"  # where the linker's code generator puts constants together
_MAP_ROW = re.compile(
    r"^ ([0-9a-f]{4}):([0-9a-f]{8})\s+(\S+)\s+([0-9a-f]{8})\s(f)?[ i]*\s*(\S.*)$", re.M | re.I
)
_CONTENT_SIZE = re.compile(r"__(?:real|xmm|vmx)@([0-9a-f]+)")


@dataclass(frozen=True, slots=True)
class Target:
    """Where a field leads. `self` is a place in the function itself, at `offset` from its first
    byte; `name` is something of which only the name is known; `data` has contents to compare;
    `function` is other code of the same unit."""

    kind: str
    name: str
    offset: int
    place: tuple[int, int] | None = None  # of the data that `name` stands for
    fallback: str = ""  # what the linker takes where nothing defines `name`

    @property
    def label(self) -> str:
        return f"{self.name}{self.offset:+#x}" if self.offset else self.name


@dataclass(frozen=True, slots=True)
class Field:
    offset: int
    kind: str
    target: Target


@dataclass(frozen=True)
class DataBlock:
    data: bytes
    fields: tuple[Field, ...]
    writable: bool
    bss: bool = False
    is_tls: bool = False


@dataclass(frozen=True)
class CompiledFunction:
    name: str
    code: bytes  # all of it: what lies before the entry, its exception funclets too
    entry: int
    fields: tuple[Field, ...]
    unwind: tuple[PdataEntry, ...]  # addresses from the first byte
    section: int
    start: int  # in the section

    @property
    def body_size(self) -> int:
        """The size of the function without what belongs to its exceptions."""
        own = [entry.function_bytes for entry in self.unwind if entry.begin_va == self.entry]
        return own[0] if own else len(self.code) - self.entry


def _trimmed(code: bytes, fields: Iterable[Field]) -> int:
    """The length without the zeros that align whatever comes next."""
    end, last = len(code), max((field.offset + 4 for field in fields), default=0)
    while end - 4 >= last and not any(code[end - 4 : end]):
        end -= 4
    return end


class ObjectCode:
    """An ordinary object file."""

    is_ltcg = False

    def __init__(self, unit: ObjectUnit) -> None:
        self.unit = unit
        self._sections = {section.index: section for section in unit.sections}
        # An old object can have a name twice: as one that it lacks, and where it is after all.
        self._symbols = {
            symbol.name: symbol for symbol in sorted(unit.symbols, key=lambda s: s.section_index is not None)
        }

    @cached_property
    def functions(self) -> dict[str, SymbolDef]:
        """Those that the source defines, without the funclets of their exceptions."""
        return {
            s.name: s
            for s in self.unit.symbols
            if s.is_function and s.section_index is not None and not _FUNCLET.match(s.name)
        }

    @cached_property
    def _unwind(self) -> dict[int, list[PdataEntry]]:
        found = defaultdict(list)
        for section in self.unit.sections:
            if section.name != _PDATA:
                continue
            for site in self.unit.relocs_by_section.get(section.index, ()):
                symbol = self._symbols[site.target_name]
                if site.kind != ADDR32 or site.offset % 8 or symbol.section_index is None:
                    raise FormatError(f"{section.name}+{site.offset:#x}: not an unwind record")
                (info,) = struct.unpack(">I", section.read(site.offset + 4, 4))
                entry = decode_info(symbol.offset + site.addend, info)
                found[symbol.section_index].append(entry)
        return {index: sorted(rows, key=lambda row: row.begin_va) for index, rows in found.items()}

    def _bounds(self, symbol: SymbolDef, section: SectionView) -> tuple[int, int]:
        if section.is_comdat:
            return 0, section.size
        unwind = self._unwind.get(section.index, ())
        handled = {entry.begin_va for entry in unwind if entry.exception_flag}
        starts = sorted(
            s.offset - 8 * (s.offset in handled)
            for s in self.functions.values()
            if s.section_index == section.index
        )
        start = symbol.offset - 8 * (symbol.offset in handled)
        after = bisect.bisect_right(starts, start)
        return start, starts[after] if after < len(starts) else section.size

    def function(self, name: str) -> CompiledFunction:
        """Raises KeyError where the unit has no such function."""
        symbol = self.functions[name]
        section = self._sections[symbol.section_index]
        start, end = self._bounds(symbol, section)
        fields = self._fields(section, start, end, (section.index, start, end))
        end = start + _trimmed(section.read(start, end - start), fields)
        unwind = tuple(
            replace(entry, begin_va=entry.begin_va - start)
            for entry in self._unwind.get(section.index, ())
            if start <= entry.begin_va < end
        )
        code = section.read(start, end - start)
        return CompiledFunction(name, code, symbol.offset - start, fields, unwind, section.index, start)

    def _fields(
        self, section: SectionView, start: int, end: int, own: tuple[int, int, int]
    ) -> tuple[Field, ...]:
        sites = self.unit.relocs_by_section.get(section.index, ())
        return tuple(
            Field(site.offset - start, site.kind, self._target(site, own))
            for site in sites
            if start <= site.offset < end
        )

    def _target(self, site: RelocSite, own: tuple[int, int, int]) -> Target:
        symbol, (section, start, end) = self._symbols[site.target_name], own
        if symbol.section_index is None:
            return Target("name", site.target_name, site.addend, fallback=site.weak_default or "")
        at = symbol.offset + site.addend
        if symbol.section_index == section and start <= at <= end:
            return Target("self", site.target_name, at - start)
        if self._sections[symbol.section_index].executable:
            return Target("function", site.target_name, site.addend)
        place = symbol.section_index, symbol.offset
        return Target("data", site.target_name, site.addend, place)

    def block(self, target: Target, own: CompiledFunction, used: int = 0) -> DataBlock:
        """The data that a target stands for, from its name to the next one."""
        index, offset = target.place
        section = self._sections[index]
        after = [s.offset for s in self.unit.symbols
                 if s.section_index == index and s.offset > offset]  # fmt: skip
        end = min(after, default=section.size)
        extent = own.section, own.start, own.start + len(own.code)
        return DataBlock(
            section.read(offset, end - offset),
            self._fields(section, offset, end, extent),
            not section.readonly,
            section.bss,
            section.name == _TLS,
        )


@dataclass(frozen=True, slots=True)
class _MapRow:
    va: int
    name: str
    is_function: bool
    from_unit: bool


class LinkedCode:
    """A DLL that the linker made of the unit and of stand-ins for the rest. It is only read."""

    is_ltcg = True

    def __init__(self, dll: bytes, map_text: str, plain: ObjectUnit) -> None:
        self.image, self.plain = parse_xenon_pe(dll), plain
        stand_ins = "stub.obj"
        found = [
            _MapRow(int(va, 16), name, bool(code), source.strip() != stand_ins)
            for _, _, name, va, code, source in _MAP_ROW.findall(map_text)
            if int(va, 16) >= self.image.effective_image_base
        ]
        self.rows = sorted(found, key=lambda row: row.va)
        self._starts = [row.va for row in self.rows]
        self._relocs = {va: (kind, low) for va, kind, low in base_relocations(self.image)}
        self._sizes = {s.name: s.size for s in plain.symbols if s.section_index is not None}

    @cached_property
    def functions(self) -> dict[str, int]:
        return {
            row.name: row.va
            for row in self.rows
            if row.is_function and row.from_unit and not _FUNCLET.match(row.name)
        }

    def function(self, name: str) -> CompiledFunction:
        va = self.functions[name]
        section = self.image.section_at(va)
        entry = self.image.pdata.at(va)
        start = va - 8 if entry and entry.exception_flag else va
        others = (row for row in self.rows if row.is_function and row.va > va)
        after = next((row.va for row in others if not _FUNCLET.match(row.name)), None)
        end = min(after or section.va + section.size, section.va + section.size)
        follower = self.image.pdata.at(end)
        end -= 8 if follower and follower.exception_flag else 0
        code = self.image.read_va(start, end - start)
        fields = self._code_fields(start, code)
        code = code[: _trimmed(code, fields)]
        unwind = tuple(
            replace(row, begin_va=row.begin_va - start)
            for row in self.image.pdata.within(start, end)
        )
        return CompiledFunction(name, code, va - start, fields, unwind, section.index, start)

    def _code_fields(self, start: int, code: bytes) -> tuple[Field, ...]:
        own, fields = (start, start + len(code)), []
        for offset in range(0, len(code) - 3, 4):
            va = start + offset
            (word,) = struct.unpack_from(">I", code, offset)
            kind, low = self._relocs.get(va) or self._relocs.get(va + 2) or (None, 0)
            if kind == WORD:
                fields.append(Field(offset, ADDR32, self._target(word, own)))
            elif kind == HIGH_ADJUSTED:
                address = split_address(word & 0xFFFF, low)
                fields.append(Field(offset, REFHI, self._target(address, own)))
            elif kind:
                name = REFLO_DS if word >> 26 in DS_OPCODES else REFLO
                fields.append(Field(offset, name, Target("name", "", 0)))
            elif word >> 26 in (16, 18) and not word & 2:
                is_long = word >> 26 == 18
                distance = signed(word & 0x03FFFFFC, 26) if is_long else signed(word & 0xFFFC, 16)
                if not own[0] <= va + distance < own[1]:
                    target = self._target(va + distance, own)
                    fields.append(Field(offset, REL24 if is_long else REL14, target))
        return tuple(fields)

    def target(self, address: int, own: CompiledFunction) -> Target:
        return self._target(address, (own.start, own.start + len(own.code)))

    def _target(self, address: int, own: tuple[int, int]) -> Target:
        if own[0] <= address < own[1]:
            return Target("self", "", address - own[0])
        section = self.image.section_at(address)
        index = bisect.bisect_right(self._starts, address) - 1
        row = self.rows[index] if index >= 0 and self._starts[index] >= section.va else None
        if row and section.executable:
            kind = "function" if row.from_unit else "name"
            return Target(kind, row.name, address - row.va)
        if row and not row.from_unit:
            return Target("name", row.name, address - row.va)
        if row and address - row.va < (self._sizes.get(row.name) or _stated_size(row.name) or 1):
            return Target("data", row.name, address - row.va, (section.index, row.va))
        # The map leaves out static variables; this is one, or a table of the compiler's.
        name = POOL if row and row.name.startswith(POOL) else f"${section.name}+"
        return Target("data", f"{name}{address - section.va:#x}", 0, (section.index, address))

    @cached_property
    def _statics(self) -> list[tuple[bytes, frozenset[int]]]:
        """(contents, places of addresses) of the variables that the map does not have."""
        named, found = {row.name for row in self.rows}, []
        sections = {section.index: section for section in self.plain.sections}
        for symbol in self.plain.symbols:
            section = sections.get(symbol.section_index)
            if section is None or section.executable or not symbol.size or symbol.name in named:
                continue
            sites = self.plain.relocs_by_section.get(section.index, ())
            places = (site.offset - symbol.offset + i for site in sites for i in range(4))
            holes = frozenset(place for place in places if 0 <= place < symbol.size)
            found.append((section.read(symbol.offset, symbol.size), holes))
        return found

    def _static_size(self, data: bytes) -> int:
        """How much of `data` is the variable at its start; 0 if none of the unit's is there."""
        fitting = (
            len(content)
            for content, holes in self._statics
            if len(content) <= len(data)
            and all(a == b or i in holes for i, (a, b) in enumerate(zip(content, data)))
        )
        return max(fitting, default=0)

    def block(self, target: Target, own: CompiledFunction, used: int = 0) -> DataBlock:
        """`used` is how much an instruction reads: a pool holds constants of other functions."""
        index, va = target.place
        section = next(s for s in self.image.sections if s.index == index)
        after = bisect.bisect_right(self._starts, va)
        end = section.va + section.size
        if after < len(self._starts):
            end = min(end, self._starts[after])
        if target.name.startswith(POOL):
            size = used
        else:
            size = self._sizes.get(target.name) or _stated_size(target.name)
            size = size or self._static_size(self.image.read_va(va, end - va))
        end = min(end, va + size) if size else end
        extent = own.start, own.start + len(own.code)
        fields = []
        for offset in range(0, end - va - 3):
            if self._relocs.get(va + offset, ("", 0))[0] == WORD:
                (address,) = struct.unpack(">I", self.image.read_va(va + offset, 4))
                fields.append(Field(offset, ADDR32, self._target(address, extent)))
        return DataBlock(
            self.image.read_va(va, end - va),
            tuple(fields),
            not section.readonly,
            section.bss or va - section.va >= len(section.data),
        )


def _stated_size(name: str) -> int:
    match = _CONTENT_SIZE.match(name)
    return len(match[1]) // 2 if match else 0


CompiledCode = ObjectCode | LinkedCode


def is_same_code(code: CompiledCode, first: str, second: str) -> bool:
    """Whether the linker may fold two functions of a unit into one, as /OPT:ICF does."""
    if first not in code.functions or second not in code.functions:
        return False
    one, other = code.function(first), code.function(second)
    return (one.code, one.entry, one.fields, one.unwind) == (other.code, other.entry, other.fields, other.unwind)


def function_files(unit: ObjectUnit) -> dict[str, str]:
    """The source file of each function that has lines in the debug data (/Z7), in lower case."""
    files, lines = _debug_files(unit)
    return {name: files[file] for name, file in lines.items() if file in files}


def _debug_files(unit: ObjectUnit) -> tuple[Mapping[int, str], Mapping[str, int]]:
    """({file: path}, {function: file of its first line}) from the C13 records in .debug$S."""
    strings, checksums, lines = b"", b"", {}
    for section in unit.sections:
        if section.name != ".debug$S" or section.data[:4] != b"\4\0\0\0":
            continue
        places, at = unit.debug_places.get(section.index, {}), 4
        while at + 8 <= len(section.data):
            kind, size = struct.unpack_from("<II", section.data, at)
            at += 8
            if kind == 0xF3:
                strings = section.data[at : at + size]
            elif kind == 0xF4:
                checksums = section.data[at : at + size]
            elif kind == 0xF2 and size >= 24 and at in places:
                name = unit.symbols[places[at]].name
                lines[name] = struct.unpack_from("<I", section.data, at + 12)[0]
            at += size + 3 & ~3
    files, at = {}, 0
    while at + 6 <= len(checksums):
        offset, length = struct.unpack_from("<IB", checksums, at)
        end = strings.find(b"\0", offset)
        files[at] = strings[offset:end].decode("latin-1").replace("/", "\\").casefold()
        at += 6 + length + 3 & ~3
    return files, lines
