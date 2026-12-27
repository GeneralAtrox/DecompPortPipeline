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

from compilers.x360_stand_ins import LEAD, SECTION as STAND_INS, SOURCE
from core.schema import RelocSite
from formats.base import FormatError, SectionView, SymbolDef
from formats.coff_ppc import ADDR32, REFHI, REFLO, REFLO_DS, REL14, REL24, DS_OPCODES, split_address
from formats.object_unit import ObjectUnit
from formats.xenon_pdata import PdataEntry, decode_info
from formats.xenon_pe import HIGH_ADJUSTED, WORD, BaseRelocationIndex, base_relocations, parse_xenon_pe
from matching.x360_code import (
    POOL, CompiledFunction, DataBlock, Field, Target, outside_addresses, private_variables, trimmed,
)  # fmt: skip
from matching.x360_flow import signed

_FUNCLET = re.compile(r"__(?:catch|unwind)\$|\$[MLN]")
_PDATA, _TLS = ".pdata", ".tls$"
_MAP_ROW = re.compile(
    r"^ ([0-9a-f]{4}):([0-9a-f]{8})\s+(\S+)\s+([0-9a-f]{8})\s(f)?[ i]*\s*(\S.*)$", re.M | re.I
)
_CONTENT_SIZE = re.compile(r"__(?:real|xmm|vmx)@([0-9a-f]+)")
_FUNCTION_INFO, _FUNCTION_INFO_SIZE = "__ehfuncinfo$", 36  # what follows it is only alignment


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
    def _private(self) -> frozenset[str]:
        return private_variables(self.unit)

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
        unwind = tuple(
            replace(entry, begin_va=entry.begin_va - start)
            for entry in self._unwind.get(section.index, ())
            if start <= entry.begin_va < end
        )
        # Virtual zero fill cannot complete a truncated instruction.
        code = section.read(start, end - start)[: max(0, len(section.data) - start)]
        code = code[: trimmed(code, fields, unwind)]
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
        # A label at the end is the function's own; whatever else starts there is not.
        is_own = start <= at < end or at == end and start <= symbol.offset < end
        if symbol.section_index == section and is_own:
            return Target("self", site.target_name, at - start)
        if self._sections[symbol.section_index].executable:
            return Target("function", site.target_name, site.addend)
        if symbol.storage_class == "section":
            symbol = self._variable(symbol.section_index, at) or symbol
        is_private = symbol.name in self._private or symbol.storage_class == "section"
        place = symbol.section_index, symbol.offset
        return Target("data", symbol.name, at - symbol.offset, place, is_private=is_private)

    def beside(self, target: Target, distance: int, own: CompiledFunction) -> Target | None:
        """What is at a distance from a variable, if that is no longer the variable itself."""
        index, offset = target.place
        at = offset + target.offset + distance
        symbol = self._variable(index, at)
        if symbol is None or symbol.offset == offset:
            return None
        is_private = symbol.name in self._private
        return Target("data", symbol.name, at - symbol.offset, (index, symbol.offset), is_private=is_private)

    def _variable(self, section: int, at: int) -> SymbolDef | None:
        """What is at a place that is given from the start of the section."""
        before = [
            s for s in self.unit.symbols
            if s.section_index == section and s.storage_class != "section" and s.offset <= at
        ]  # fmt: skip
        return max(before, key=lambda s: s.offset, default=None)

    def block(self, target: Target, own: CompiledFunction, used: int = 0) -> DataBlock:
        """The data that a target stands for, from its name to the next one."""
        index, offset = target.place
        section = self._sections[index]
        after = [s.offset for s in self.unit.symbols
                 if s.section_index == index and s.offset > offset]  # fmt: skip
        end = min(after, default=section.size)
        end = offset + _own_size(target.name, end - offset)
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
        if any(section.name == STAND_INS for section in plain.sections):
            raise FormatError(f"the source has a section {STAND_INS}, which is for stand-ins")
        found = [
            _MapRow(int(va, 16), name, bool(code), source.strip() != SOURCE)
            for _, _, name, va, code, source in _MAP_ROW.findall(map_text)
            if int(va, 16) >= self.image.effective_image_base
        ]
        self.rows = sorted(found, key=lambda row: row.va)
        self._starts = [row.va for row in self.rows]
        self._relocs = BaseRelocationIndex(base_relocations(self.image))
        self._sizes = {s.name: s.size for s in plain.symbols if s.section_index is not None}
        self._private = private_variables(plain)
        self._outside = outside_addresses(plain)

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
        stored = max(0, section.va + len(section.data) - start)
        code = self.image.read_va(start, end - start)[:stored]
        fields = self._code_fields(start, code)
        unwind = tuple(
            replace(row, begin_va=row.begin_va - start)
            for row in self.image.pdata.within(start, end)
        )
        code = code[: trimmed(code, fields, unwind)]
        return CompiledFunction(name, code, va - start, fields, unwind, section.index, start)

    def _code_fields(self, start: int, code: bytes) -> tuple[Field, ...]:
        own, fields = (start, start + len(code)), []
        relocations = self._relocs.instructions(*own)
        for offset in range(0, len(code) - 3, 4):
            va = start + offset
            (word,) = struct.unpack_from(">I", code, offset)
            kind, low = relocations.get(va, (None, 0))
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

    def beside(self, target: Target, distance: int, own: CompiledFunction) -> Target | None:
        """What is at a distance from a variable, if that is no longer the variable itself."""
        try:
            found = self.target(target.place[1] + target.offset + distance, own)
        except FormatError:
            return None
        # What another section has there is not beside it: the linker puts them where it likes.
        is_other = found.kind == "data" and found.name != target.name and found.place[0] == target.place[0]
        return found if is_other else None

    def _beyond(self, address: int) -> Target:
        """An address outside of all sections: of the variable that is closest to it."""
        rows = [row for row in self.rows if self._sizes.get(row.name) and not row.is_function]
        if not rows:
            return Target("name", f"${address:#x}", 0, is_private=True)
        return self._of(min(rows, key=lambda row: max(row.va - address, address - row.va - self._sizes[row.name])), address)

    def _of(self, row: _MapRow, address: int) -> Target:
        place = self.image.section_at(row.va).index, row.va
        return Target("data", row.name, address - row.va, place, is_private=row.name in self._private)

    def _pointed(self, name: str, offset: int, address: int, own: tuple[int, int]) -> Target:
        """Where an address in a variable leads. The object without /GL tells of which other variable
        it is made, if it is not in that one."""
        other, distance = self._outside.get((name, offset), ("", 0))
        rows = [row for row in self.rows if row.name == other and row.va + distance == address]
        return self._of(rows[0], address) if len(rows) == 1 else self._target(address, own)

    def _target(self, address: int, own: tuple[int, int]) -> Target:
        if own[0] <= address < own[1]:
            return Target("self", "", address - own[0])
        try:
            section = self.image.section_at(address)
        except FormatError:
            return self._beyond(address)
        index = bisect.bisect_right(self._starts, address) - 1
        row = self.rows[index] if index >= 0 and self._starts[index] >= section.va else None
        if row and section.executable:
            kind = "function" if row.from_unit else "name"
            return Target(kind, row.name, address - row.va)
        if section.name == STAND_INS:
            # Each has this much room before it, for an address below the variable's own.
            last = min(address + LEAD, section.va + section.size - 1)
            row = self.rows[bisect.bisect_right(self._starts, last) - 1]
            return Target("name", row.name, address - row.va)
        if row and row.from_unit:
            if address - row.va < (self._sizes.get(row.name) or _stated_size(row.name) or 1):
                return self._of(row, address)
        place = section.index, address
        if row and row.name.startswith(POOL):
            return Target("data", f"{POOL}{address - section.va:#x}", 0, place)
        # A table or a string of the compiler's, or a variable of which nothing says where it is.
        data = self.image.read_va(address, self._room(section, address))
        lost = self._fitting(data, is_private=True)
        if not section.readonly:
            left = [name for name, _, _ in self._statics if name in self._private]
            if len(left) == 1 and lost == self._sizes[left[0]] <= 4:  # there is nothing else that it can be
                return Target("data", left[0], 0, place, is_private=True)
        is_private = bool(lost) or not self._fitting(data, is_private=False)
        return Target("data", f"${section.name}+{address - section.va:#x}", 0, place, is_private=is_private)

    def _room(self, section: SectionView, va: int) -> int:
        """How far it is to the next name, or to the end of the section."""
        after = bisect.bisect_right(self._starts, va)
        end = section.va + section.size
        return (min(end, self._starts[after]) if after < len(self._starts) else end) - va

    @cached_property
    def _statics(self) -> list[tuple[str, bytes, frozenset[int]]]:
        """(name, contents, places of addresses) of the variables that the map does not have."""
        named, found = {row.name for row in self.rows}, []
        sections = {section.index: section for section in self.plain.sections}
        for symbol in self.plain.symbols:
            section = sections.get(symbol.section_index)
            if section is None or section.executable or not symbol.size or symbol.name in named:
                continue
            sites = self.plain.relocs_by_section.get(section.index, ())
            places = (site.offset - symbol.offset + i for site in sites for i in range(4))
            holes = frozenset(place for place in places if 0 <= place < symbol.size)
            content = section.read(symbol.offset, _own_size(symbol.name, symbol.size))
            found.append((symbol.name, content, holes))
        return found

    def _fitting(self, data: bytes, is_private: bool | None = None) -> int:
        """How much of `data` is the variable at its start; 0 if none of the unit's is there."""
        fitting = (
            len(content)
            for name, content, holes in self._statics
            if len(content) <= len(data)
            and (is_private is None or is_private == (name in self._private))
            and all(a == b or i in holes for i, (a, b) in enumerate(zip(content, data)))
        )
        return max(fitting, default=0)

    def block(self, target: Target, own: CompiledFunction, used: int = 0) -> DataBlock:
        """`used` is how much an instruction reads: a pool holds constants of other functions."""
        index, va = target.place
        section = next(s for s in self.image.sections if s.index == index)
        end = va + self._room(section, va)
        if target.name.startswith(POOL):
            size = min(used, self._constant_size(self.image.read_va(va, end - va)) or used)
        else:
            size = self._sizes.get(target.name) or _stated_size(target.name)
            size = size or self._fitting(self.image.read_va(va, end - va))
        end = min(end, va + size) if size else end
        extent = own.start, own.start + len(own.code)
        fields = []
        for offset in range(0, end - va - 3):
            if self._relocs.by_address.get(va + offset, ("", 0))[0] == WORD:
                (address,) = struct.unpack(">I", self.image.read_va(va + offset, 4))
                fields.append(Field(offset, ADDR32, self._pointed(target.name, offset, address, extent)))
        return DataBlock(
            self.image.read_va(va, end - va),
            tuple(fields),
            not section.readonly,
            section.bss or va - section.va >= len(section.data),
        )

    @cached_property
    def _constants(self) -> frozenset[bytes]:
        """The float and vector constants of the unit, which is all that a pool can hold."""
        names = (_CONTENT_SIZE.match(symbol.name) for symbol in self.plain.symbols)
        return frozenset(bytes.fromhex(match[1]) for match in names if match and not len(match[1]) % 2)

    def _constant_size(self, data: bytes) -> int:
        """The size of the constant at the start of `data`, the largest one that it can be."""
        return max((len(own) for own in self._constants if data.startswith(own)), default=0)


def _own_size(name: str, size: int) -> int:
    return min(size, _FUNCTION_INFO_SIZE) if name.startswith(_FUNCTION_INFO) else size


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
