"""SuperH COFF objects of the older GNU tools (`sh-coff`, `sh-hms`): no PE, and big-endian for SH-2.

A relocation takes 16 bytes here: address, symbol, a value of its own, type, and the letters "SC".
Other builds of the assembler wrote it in 12 or 10 bytes, so the space that a section's table takes
decides. A field already has its symbol's value in it where the object defines that symbol.
"""
from __future__ import annotations

import re
import struct
from bisect import bisect_right
from dataclasses import replace
from typing import Literal, NamedTuple

from arch.sh import KINDS
from arch.sh_code import CodeText, follow
from arch.sh_insns import NOP, branch_of
from core.schema import RelocSite
from formats.base import READ_ONLY_NAMES, FormatError, SectionView, StorageClass, SymbolDef, take
from formats.elf_sh import MARK_KINDS, SH_ARCHES, in_place, marks_of
from formats.object_unit import with_sizes, with_unique_names
from formats.sh_unit import ShObjectUnit, c_names, damage_is_format_error, holds_data, pool_targets, signed

_MAGICS = {b"\x05\x00": ">", b"\x50\x05": "<"}
_HEADER, _SECTION_SIZE, _SYMBOL_SIZE = 20, 40, 18
_LINKED = 0x0002  # F_EXEC
_TEXT, _DATA, _BSS = 0x20, 0x40, 0x80
_NOT_LOADED = (".comment", ".stab", ".debug")
_EXTERNAL, _STATIC, _LABEL = 2, 3, 6
_ABSOLUTE = -1
_FUNCTION_TYPE = 0x20
_LOCAL = re.compile(r"_[A-Za-z_][A-Za-z0-9_]*\.\d+")
_STRING = re.compile(r"LC\d+")
_NO_SYMBOL = 0xFFFFFFFF
# From the numbers of BFD's coff/sh.h
_TYPES = {
    9: "R_SH_PCDISP8BY4", 10: "R_SH_PCDISP8BY2", 11: "R_SH_PCDISP8", 12: "R_SH_PCDISP",
    14: "R_SH_IMM32", 16: "R_SH_IMM8", 22: "R_SH_PCRELIMM8BY2", 23: "R_SH_PCRELIMM8BY4",
    24: "R_SH_IMM16", 25: "R_SH_SWITCH16", 26: "R_SH_SWITCH32", 27: "R_SH_USES", 28: "R_SH_COUNT",
    29: "R_SH_ALIGN", 30: "R_SH_CODE", 31: "R_SH_DATA", 32: "R_SH_LABEL", 33: "R_SH_SWITCH8",
}  # fmt: skip


class _Header(NamedTuple):
    name: bytes
    physical: int
    va: int
    size: int
    data_at: int
    relocs_at: int
    lines_at: int
    reloc_count: int
    line_count: int
    flags: int


class _Reloc(NamedTuple):
    va: int
    symbol: int
    type: int


def is_sh_coff(data: bytes) -> bool:
    """Checked by the file's layout too, because two bytes say little."""
    endian = _MAGICS.get(data[:2])
    if endian is None or len(data) < _HEADER:
        return False
    _, sections, _, symbols_at, symbols, optional, _ = struct.unpack_from(f"{endian}HHIIIHH", data)
    end = _HEADER + optional + _SECTION_SIZE * sections
    return 0 < sections and end <= len(data) and symbols_at + _SYMBOL_SIZE * symbols <= len(data)


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.endian = data, _MAGICS[data[:2]]
        self.untyped: set[int] = set()
        _, count, _, self.symbols_at, self.symbol_count, optional, flags = struct.unpack_from(
            f"{self.endian}HHIIIHH", data
        )
        if flags & _LINKED:
            raise FormatError("a linked SH-COFF file, not an object")
        layout = struct.Struct(f"{self.endian}8sIIIIIIHHI")
        at = _HEADER + optional
        self.headers = [
            _Header(*layout.unpack_from(data, at + _SECTION_SIZE * i)) for i in range(count)
        ]
        self.tables_at = at + _SECTION_SIZE * count
        self.strings_at = self.symbols_at + _SYMBOL_SIZE * self.symbol_count
        if self.symbol_count and self.symbols_at < self.tables_at:
            raise FormatError(f"SH-COFF symbols at {self.symbols_at:#x} are inside the headers")
        self.strings_end = self.strings_at
        if self.symbols_at and len(data) > self.strings_at:
            size = int.from_bytes(take(data, self.strings_at, 4, "string table"), self.order)
            take(data, self.strings_at, size, "string table")
            self.strings_end += size

    @property
    def order(self) -> Literal["big", "little"]:
        return "big" if self.endian == ">" else "little"

    def content(self, offset: int, size: int, what: str) -> bytes:
        """`size` bytes that a section header places, which cannot be the headers themselves."""
        if size and offset < self.tables_at:
            raise FormatError(f"{what} at {offset:#x} is inside the headers")
        return take(self.data, offset, size, what)

    def name(self, raw: bytes) -> str:
        zero, offset = struct.unpack(f"{self.endian}II", raw)
        if zero == 0 and offset:
            start = self.strings_at + offset
            end = self.data.find(b"\0", start, self.strings_end)
            if offset < 4 or end < 0:
                raise FormatError(f"SH-COFF name at {start:#x} has no end")
            raw = self.data[start:end]
        return raw.rstrip(b"\0").decode("latin-1")

    def sections(self) -> dict[int, SectionView]:
        views = {}
        for index, header in enumerate(self.headers, 1):
            name, bss = self.name(header.name), bool(header.flags & _BSS)
            if not header.flags & (_TEXT | _DATA | _BSS) or name.startswith(_NOT_LOADED):
                continue
            data = b"" if bss else self.content(header.data_at, header.size, f"section {name}")
            is_code = bool(header.flags & _TEXT) and name not in READ_ONLY_NAMES
            views[index] = SectionView(
                index, name, 0, header.size, 0 if bss else header.data_at, data,
                executable=is_code, readonly=name in READ_ONLY_NAMES, bss=bss, alignment=4,
            )  # fmt: skip
        return views

    def symbols(self, sections: dict[int, SectionView]) -> tuple[dict[int, SymbolDef], dict[int, int]]:
        """Symbols by index without file names and debug information, and what each has as value."""
        layout = struct.Struct(f"{self.endian}8sIhHBB")
        symbols, values, index = {}, {}, 0
        while index < self.symbol_count:
            at = self.symbols_at + _SYMBOL_SIZE * index
            raw, value, number, kind, storage, extra = layout.unpack_from(self.data, at)
            this, index = index, index + 1 + extra
            if storage not in (_EXTERNAL, _STATIC, _LABEL) or number < _ABSOLUTE:
                continue
            section, name = sections.get(number), self.name(raw)
            if section is None and number > 0:
                continue
            how: StorageClass = "external" if storage == _EXTERNAL else "static"
            if section is None:
                how = "absolute" if number else "common" if value else "undefined"
            elif storage == _STATIC and name == section.name:
                how = "section"
            values[this] = value
            offset = value - self.headers[number - 1].va if section else value
            size = value if how == "common" else 0
            if size:  # ELF has the alignment here, but this format does not say it
                offset = 0
            if section and not 0 <= offset <= section.size:
                raise FormatError(f"SH-COFF symbol {name} is outside {section.name}")
            if not kind and how == "static":
                self.untyped.add(this)
            is_function = bool(
                section and section.executable and how != "section"
                and (kind & 0x30 == _FUNCTION_TYPE or name.startswith("_")
                     and not (how == "static" and _LOCAL.fullmatch(name)))
            )  # fmt: skip
            symbols[this] = SymbolDef(
                name, section.name if section else None, number if section else None,
                offset, offset, size, how, is_function,
            )  # fmt: skip
        return symbols, values

    def relocs(self, index: int) -> list[_Reloc]:
        header = self.headers[index - 1]
        if not header.reloc_count:
            return []
        starts = [len(self.data), self.symbols_at or len(self.data)]
        for other in self.headers:
            starts += [at for at in (other.data_at, other.relocs_at, other.lines_at) if at]
        behind = [at for at in starts if at > header.relocs_at]
        if header.relocs_at < self.tables_at or not behind:
            name = self.name(header.name)
            raise FormatError(f"relocations of {name} at {header.relocs_at:#x} are not in the file")
        room = min(behind) - header.relocs_at
        for size, layout in ((16, "IIiH2s"), (12, "IIHH"), (10, "IIH")):
            if size * header.reloc_count > room:
                continue
            table = take(self.data, header.relocs_at, size * header.reloc_count, "relocations")
            rows = list(struct.iter_unpack(self.endian + layout, table))
            found = [_Reloc(row[0], row[1], row[3] if size == 16 else row[2]) for row in rows]
            if all(self._is_sound(reloc, header) for reloc in found):
                return found
        raise FormatError(f"relocations of {self.name(header.name)} have an unknown layout or type")

    def _is_sound(self, reloc: _Reloc, header: _Header) -> bool:
        return (
            reloc.type in _TYPES
            and header.va <= reloc.va <= header.va + header.size
            and (reloc.symbol < self.symbol_count or reloc.symbol == _NO_SYMBOL)
        )


def _function_body(data, first, stop, endian):
    """Look for an exit or a call that may never return. An entry call alone would
    destroy the incoming PR before the function could save it for an rts."""
    if first % 2 or stop < first + 4:
        return False
    text = CodeText(data[first:stop], first, endian)
    reach = follow(text, first)
    initial = branch_of(text.words[0], first)
    # Following a noreturn call can run straight into its literal pool.
    pool = {at for r in reach.refs if r.width for at in range(r.address, r.address + r.width, 2)}
    code = {pc: text.words[(pc - first) // 2] for pc in sorted(reach.code - pool)}
    pushes = any(word == 0x4F22 or word & 0xFF0F == 0x2F06 for word in code.values())
    for pc, word in code.items():
        if not word:
            return False
        branch = branch_of(word, pc)
        if not branch or pc + 2 not in reach.slots:
            continue
        if branch.kind in ("rts", "rte", "jmp", "bra"):
            return branch.kind != "rts" or not (initial and initial.is_call)
        if branch.is_call and pc > first and (pushes or pool):
            return True
    return False


def _string_stop(data, first, stop, order):
    """Only zero bytes and complete nop halfwords can pad a stripped string."""
    nul = data.find(b"\0", first, stop)
    if nul < 0:
        return first
    end = nul + 1
    if end < stop and end % 2:
        if data[end]:
            return nul & ~1
        end += 1
    limit = min(stop, (nul + 4) & ~3)
    while end + 2 <= limit and int.from_bytes(data[end:end + 2], order) in (0, NOP):
        end += 2
    return end


def _text_objects(reader, section, symbols, rows):
    """Cygnus strips LC labels, leaving a section relocation with the offset in the field."""
    group = {i: s for i, s in symbols.items() if s.section_index == section.index}
    pointers = {
        at: in_place(kind, section.data, at, reader.endian) - reader.headers[index - 1].va
        for index, at, kind, number in rows
        if index == section.index and number in group and kind == "R_SH_IMM32"
    }
    if not pointers and not any(_LOCAL.fullmatch(s.name) for s in group.values()):
        return ()
    bounds = sorted({s.offset for s in group.values()} | {section.size})

    def owner(at):
        return bounds[bisect_right(bounds, at) - 1] if bounds[0] <= at < section.size else at

    # A table may be addressed at an interior element. An indexed call through it
    # can reach any of its relocated entries, but none from the next symbol.
    cells = {}
    for at, target in pointers.items():
        cells.setdefault(owner(at), set()).add(target)
    callbacks = {p: cells[start] for p in pointers.values() if (start := owner(p)) in cells}
    # Static callbacks whose addresses escape may have no reachable caller here.
    entries = {s.offset for i, s in group.items() if s.is_function and i not in reader.untyped}
    for i, s in group.items():
        if i in reader.untyped and not _LOCAL.fullmatch(s.name) and s.offset < section.size:
            end = bounds[bisect_right(bounds, s.offset)]
            if _function_body(section.data, s.offset, end, reader.endian):
                entries.add(s.offset)
    loaded, code, reads, occupied = pool_targets(section, reader.endian, entries, pointers, callbacks)
    reads_by_owner: dict[int, set[int]] = {}
    for at in reads:
        start = owner(at)
        if start not in code:
            reads_by_owner.setdefault(start, set()).add(at)
    tables, protected = set(), set()
    for i, s in group.items():
        if s.storage_class == "section":
            continue
        local = _LOCAL.fullmatch(s.name)
        candidate = i in reader.untyped and (local or s.is_function)
        if candidate and s.offset in reads_by_owner and s.offset < section.size:
            hits = reads_by_owner[s.offset]
            # An address-taken nested function can precede a stripped trampoline read after its body.
            nested = local and s.offset not in hits and _function_body(
                section.data, s.offset, min(hits), reader.endian
            )
            if not nested and (local or s.offset not in entries):
                tables.add(s.offset)
                symbols[i] = replace(s, is_function=False)
                continue
        if local and (i in reader.untyped or s.offset in code):
            symbols[i] = replace(s, is_function=True)
        if s.is_function or not _STRING.fullmatch(s.name):
            protected.add(s.offset)
    starts = sorted(set(bounds) | loaded)
    spans = []
    for first in sorted((loaded | tables) - protected):
        if first % 2 or not 0 <= first < section.size:
            continue
        if first in tables:
            stop = bounds[bisect_right(bounds, first)]
        else:
            if first in occupied or owner(first) in tables:
                continue
            stop = _string_stop(section.data, first, starts[bisect_right(starts, first)], reader.order)
            if stop <= first:
                continue
        spans.append((first, stop))
    return tuple(spans)


@damage_is_format_error("SH-COFF")
def parse_sh_coff_object(data: bytes, binary_id: str = "", build_id: str = "") -> ShObjectUnit:
    if not is_sh_coff(data):
        raise FormatError("not a SuperH COFF object")
    reader = _Reader(data)
    endianness = "big" if reader.endian == ">" else "little"
    arch = SH_ARCHES[endianness]
    sections = reader.sections()
    symbols, values = reader.symbols(sections)
    markers, rows, fields = [], [], {}
    for index, section in sections.items():
        for va, symbol, number in reader.relocs(index):
            offset, kind = va - reader.headers[index - 1].va, _TYPES[number]
            if kind in MARK_KINDS:
                markers.append((index, offset, kind))
                continue
            if kind not in KINDS:
                raise FormatError(f"SuperH relocation {kind} at {offset:#x} is not supported")
            if symbol not in symbols:
                raise FormatError(f"{section.name}+{offset:#x} refers to missing symbol {symbol}")
            rows.append((index, offset, kind, symbol))
            if holds_data(kind):
                fields.setdefault(index, []).append(offset)
    fields = {index: sorted(offsets) for index, offsets in fields.items()}
    spans = {i: _text_objects(reader, s, symbols, rows) for i, s in sections.items() if s.executable}
    # with_sizes uses only function starts as dividers in executable sections. Give it
    # temporary boundaries so even the trailing-padding decoder stops before the data.
    bounds = {}
    lengths = {}
    for index, ranges in spans.items():
        for first, stop in ranges:
            lengths[index, first] = stop - first
            bounds[-1 - len(bounds)] = SymbolDef(
                "", sections[index].name, index, first, first, stop - first, "static", True
            )
    for i, symbol in symbols.items():
        length = lengths.get((symbol.section_index, symbol.offset))
        if length and symbol.storage_class == "static":
            symbols[i] = symbol.sized(length, 0, 0)
    sized = with_sizes(symbols | bounds, sections, arch, fields)
    named = with_unique_names({i: sized[i] for i in symbols})
    names = c_names(symbol.name for symbol in named.values())
    sites: dict[int, list[RelocSite]] = {}
    for index, offset, kind, number in rows:
        symbol = named[number]
        if not holds_data(kind) and symbol.section_index == index:
            continue  # GNU as has filled this in; it is recorded for the relaxing linker
        if KINDS[kind][0] == "pool":
            raise FormatError(f"load at {offset:#x} reads another section's constant")
        addend = in_place(kind, sections[index].data, offset, reader.endian)
        if holds_data(kind):
            addend -= values[number] if symbol.section_index is not None else 0
        else:
            addend -= 4  # BFD takes a branch to an unknown symbol from the instruction itself
        state = "extern" if symbol.storage_class in ("undefined", "common") else "defined"
        state = "absolute" if symbol.storage_class == "absolute" else state
        site = RelocSite(offset, kind, state, names[symbol.name], signed(addend, 32))
        sites.setdefault(index, []).append(site)
    return ShObjectUnit(
        "sh_coff", arch, endianness, tuple(sections.values()),
        tuple(replace(symbol, name=names[symbol.name]) for symbol in named.values()),
        {i: tuple(sorted(found, key=lambda site: site.offset)) for i, found in sites.items()},
        build_id, binary_id, marks=marks_of(markers), text_data={i: v for i, v in spans.items() if v},
    )  # fmt: skip
