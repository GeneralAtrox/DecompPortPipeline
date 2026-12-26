"""COFF object files, in the classic and the /bigobj layout."""
from __future__ import annotations

import base64
import dataclasses
import struct
from dataclasses import dataclass

from arch import get_adapter
from core.schema import RelocSite
from formats import coff_ppc
from formats.base import (
    Endianness,
    FormatError,
    SectionView,
    StorageClass,
    SymbolDef,
    c_string,
    take,
)
from formats.object_unit import ObjectUnit, with_sizes, with_unique_names

MACHINES = {0x014C: "x86_32", 0x8664: "x86_64", coff_ppc.MACHINE: coff_ppc.ARCH}

_BIGOBJ_ID = bytes.fromhex("d1baa1c7baeea94baf20faf66aa4dcb8")
_I386_KINDS = {
    1: "DIR16", 2: "REL16", 6: "DIR32", 7: "DIR32NB", 10: "SECTION", 11: "SECREL", 12: "TOKEN",
    20: "REL32",
}  # fmt: skip
_AMD64_KINDS = {
    1: "ADDR64", 2: "ADDR32", 3: "ADDR32NB", 4: "REL32", 5: "REL32_1", 6: "REL32_2",
    7: "REL32_3", 8: "REL32_4", 9: "REL32_5", 10: "SECTION", 11: "SECREL", 13: "TOKEN",
}  # fmt: skip
_KINDS = {
    "x86_32": {number: f"IMAGE_REL_I386_{name}" for number, name in _I386_KINDS.items()},
    "x86_64": {number: f"IMAGE_REL_AMD64_{name}" for number, name in _AMD64_KINDS.items()},
}

_CNT_CODE, _CNT_UNINITIALIZED, _LNK_INFO, _LNK_REMOVE = 0x20, 0x80, 0x200, 0x800
_LNK_COMDAT, _MANY_RELOCS = 0x1000, 0x01000000
_DEBUG_SYMBOLS = ".debug$S"
_DISCARDABLE, _EXECUTE, _WRITE = 0x02000000, 0x20000000, 0x80000000
_ASSOCIATIVE = 5
_ANY, _SAME_SIZE, _LARGEST = 2, 3, 6

_EXTERNAL, _STATIC, _LABEL, _FUNCTION_LINES, _FILE, _SECTION, _WEAK = 2, 3, 6, 101, 103, 104, 105
_FUNCTION_TYPE = 0x20


@dataclass(frozen=True)
class _Header:
    arch: str
    section_count: int
    section_table: int
    symbol_table: int
    symbol_count: int
    symbol: struct.Struct

    @property
    def strings(self) -> int:
        return self.symbol_table + self.symbol.size * self.symbol_count


def is_import_member(data: bytes) -> bool:
    """True for a .lib member that only names a DLL's export."""
    return data[:6] == b"\0\0\xff\xff\0\0"


def byte_order(arch: str) -> Endianness:
    """Of a section's contents; the tables of every COFF file are little-endian."""
    return "big" if arch == coff_ppc.ARCH else "little"


def _read_header(data: bytes) -> _Header:
    coff_ppc.refuse_ltcg(data)
    big = data[:4] == b"\0\0\xff\xff"
    if big:
        _, _, version, machine, _, class_id = struct.unpack_from("<HHHHI16s", data)
        if version < 2 or class_id != _BIGOBJ_ID:
            raise FormatError("not a machine-code object: import record or link-time code (/GL)")
        sections, symbols, symbol_count = struct.unpack_from("<III", data, 44)
        section_table, layout = 56, "<8sIiHBB"
    else:
        machine, sections, _, symbols, symbol_count, optional, _ = struct.unpack_from(
            "<HHIIIHH", data
        )
        section_table, layout = 20 + optional, "<8sIhHBB"
    if machine not in MACHINES:
        raise FormatError(f"not a supported COFF object (machine {machine:#06x})")
    layout = struct.Struct(layout)
    return _Header(MACHINES[machine], sections, section_table, symbols, symbol_count, layout)


def parse_coff_object(data: bytes, binary_id: str = "", build_id: str = "") -> ObjectUnit:
    header = _read_header(data)
    symbol_bytes = header.symbol.size * header.symbol_count
    take(data, header.symbol_table, symbol_bytes, "symbol table")

    def string(offset: int) -> str:
        return c_string(data, header.strings + offset, "long name")

    raw_sections = _read_sections(data, header, string)
    raw_symbols, selections = _read_symbols(data, header, string, raw_sections)
    if header.arch == coff_ppc.ARCH:
        stamps = {i for i, raw in raw_sections.items() if raw.name == coff_ppc.BUILD_STAMP}
        raw_sections = {i: raw for i, raw in raw_sections.items() if i not in stamps}
        raw_symbols = {i: raw for i, raw in raw_symbols.items() if raw.section not in stamps}
    sections = {
        index: _section_view(data, index, raw, selections.get(index))
        for index, raw in raw_sections.items()
    }
    symbols = {
        index: _symbol_def(raw, sections, selections) for index, raw in raw_symbols.items()
    }
    rows = {
        index: _reloc_rows(data, raw)
        for index, raw in raw_sections.items()
        if raw.reloc_count and not raw.flags & (_LNK_INFO | _LNK_REMOVE | _DISCARDABLE)
    }
    fields = {index: sorted({row[0] for row in rows[index]}) for index in rows}
    symbols = with_unique_names(with_sizes(symbols, sections, header.arch, fields))
    for index, raw in raw_symbols.items():
        if raw.weak_default in symbols:
            default = symbols[raw.weak_default].name
            symbols[index] = dataclasses.replace(symbols[index], weak_default=default)
    relocs = {
        index: _read_relocs(header.arch, sections[index], found, symbols)
        for index, found in rows.items()
    }
    return ObjectUnit(
        format_name="coff",
        arch=header.arch,
        endianness=byte_order(header.arch),
        sections=tuple(sections.values()),
        symbols=tuple(symbols.values()),
        relocs_by_section=relocs,
        build_id=build_id,
        binary_id=binary_id,
        debug_places=_debug_places(data, raw_sections, list(symbols), header.arch),
    )


@dataclass(frozen=True)
class _RawSection:
    name: str
    va: int
    size: int
    file_offset: int
    relocs: int
    reloc_count: int
    flags: int


@dataclass(frozen=True)
class _RawSymbol:
    name: str
    value: int
    section: int
    type: int
    storage: int
    weak_default: int | None = None  # index of the symbol that is used if nothing defines this one


def _read_sections(data: bytes, header: _Header, string) -> dict[int, _RawSection]:
    take(data, header.section_table, 40 * header.section_count, "COFF section table")
    sections = {}
    for index in range(header.section_count):
        name, _, va, size, raw, relocs, _, count, _, flags = struct.unpack_from(
            "<8sIIIIIIHHI", data, header.section_table + 40 * index
        )
        name = name.rstrip(b"\0").decode("utf-8", "surrogateescape")
        if name.startswith("//"):  # base64, for string tables past 9,999,999 bytes
            packed = base64.b64decode("A" * (8 - len(name[2:])) + name[2:])
            name = string(int.from_bytes(packed, "big"))
        elif name[:1] == "/" and name[1:].isdigit():
            name = string(int(name[1:]))
        if flags & _MANY_RELOCS and count == 0xFFFF:  # the real count is in the first record
            record = take(data, relocs, 10, f"extended relocation count of {name}")
            count = int.from_bytes(record[:4], "little")
            if count < 1:
                raise FormatError(f"invalid extended relocation count of {name}")
            take(data, relocs, 10 * count, f"relocations of {name}")
            count -= 1
            relocs += 10
        sections[index + 1] = _RawSection(name, va, size, raw, relocs, count, flags)
    return sections


def _read_symbols(
    data: bytes, header: _Header, string, sections: dict[int, _RawSection]
) -> tuple[dict[int, _RawSymbol], dict[int, tuple[int, int]]]:
    """Symbols by table index, and (selection, associated section) of each COMDAT section."""
    symbols, selections = {}, {}
    size, index = header.symbol.size, 0
    while index < header.symbol_count:
        at = header.symbol_table + size * index
        name, value, section, kind, storage, aux = header.symbol.unpack_from(data, at)
        index, own_index = index + 1 + aux, index
        if storage in (_FUNCTION_LINES, _FILE) or section < -1:
            continue
        if name[:4] == b"\0\0\0\0":
            text = string(int.from_bytes(name[4:], "little"))
        else:
            text = name.rstrip(b"\0").decode("utf-8", "surrogateescape")
        if section > header.section_count:
            raise FormatError(f"symbol {text} is in section {section}, which does not exist")
        if storage == _STATIC and aux and not value and section > 0 and kind != _FUNCTION_TYPE:
            if text == sections[section].name:
                storage = _SECTION
                low, selection, high = struct.unpack_from("<HBxH", data, at + size + 12)
                if sections[section].flags & _LNK_COMDAT:
                    wide = size == 20
                    selections[section] = selection, low | (high << 16 if wide else 0)
        default = None
        if storage == _WEAK and aux:
            (default,) = struct.unpack_from("<I", data, at + size)
        symbols[own_index] = _RawSymbol(text, value, section, kind, storage, default)
    return symbols, selections


def _section_view(
    data: bytes, index: int, raw: _RawSection, comdat: tuple[int, int] | None
) -> SectionView:
    bss = bool(raw.flags & _CNT_UNINITIALIZED)
    return SectionView(
        index=index,
        name=raw.name,
        va=raw.va,
        size=raw.size,
        file_offset=raw.file_offset,
        data=b"" if bss else take(data, raw.file_offset, raw.size, f"section {raw.name}"),
        executable=bool(raw.flags & (_CNT_CODE | _EXECUTE)),
        readonly=not raw.flags & _WRITE and not bss,
        bss=bss,
        is_comdat=bool(raw.flags & _LNK_COMDAT),
        associated_with=comdat[1] if comdat and comdat[0] == _ASSOCIATIVE else None,
        is_replaceable=bool(comdat and comdat[0] in (_ANY, _SAME_SIZE, _LARGEST)),
    )


def _symbol_def(
    raw: _RawSymbol, sections: dict[int, SectionView], selections: dict[int, tuple[int, int]]
) -> SymbolDef:
    section = sections.get(raw.section)
    weak = raw.storage == _WEAK
    storage: StorageClass
    size = 0
    if section is None:
        storage = "absolute" if raw.section == -1 else "undefined"
        if raw.section == 0 and raw.value and raw.storage == _EXTERNAL:
            storage, size = "common", raw.value
    elif raw.storage == _SECTION:
        storage = "section"
    elif raw.storage == _LABEL:
        storage = "label"
    else:
        storage = "external" if raw.storage in (_EXTERNAL, _WEAK) else "static"
    return SymbolDef(
        name=raw.name,
        section=section.name if section else None,
        section_index=section.index if section else None,
        offset=raw.value,
        va=raw.value + (section.va if section else 0),
        size=size,
        storage_class=storage,
        is_function=raw.type == _FUNCTION_TYPE,
        is_comdat=bool(section and section.is_comdat),
        is_weak=weak,
    )


def _debug_places(
    data: bytes, sections: dict[int, _RawSection], order: list[int], arch: str
) -> dict[int, dict[int, int]]:
    """Which symbols the records for a debugger are of. None of a section whose relocations are damaged."""
    places, found = {index: place for place, index in enumerate(order)}, {}
    for index, raw in sections.items():
        if raw.name != _DEBUG_SYMBOLS or not raw.reloc_count:
            continue
        try:
            rows = _reloc_rows(data, raw)
        except FormatError:
            continue
        # On PowerPC an address can take a second record, a PAIR, whose symbol is only a number.
        own = rows if arch != coff_ppc.ARCH else coff_ppc.without_pairs(rows)
        found[index] = {offset: places[symbol] for offset, symbol, _ in own if symbol in places}
    return found


def _reloc_rows(data: bytes, raw: _RawSection) -> list[tuple[int, int, int]]:
    """(offset in the section, symbol index, type) of every relocation that changes a field."""
    table = take(data, raw.relocs, 10 * raw.reloc_count, f"relocations of {raw.name}")
    rows = struct.iter_unpack("<IIH", table)
    return [(va - raw.va, symbol, number) for va, symbol, number in rows if number]


def _target_kind(target: SymbolDef) -> str:
    if target.section_index is not None:
        return "defined"
    undefined = target.storage_class in ("undefined", "common")
    return "extern" if undefined else target.storage_class


def _read_relocs(
    arch: str,
    section: SectionView,
    rows: list[tuple[int, int, int]],
    symbols: dict[int, SymbolDef],
) -> tuple[RelocSite, ...]:
    """The addend is what the field held: the linker adds the target's address to it."""
    if arch == coff_ppc.ARCH:
        return coff_ppc.read_relocs(section, rows, symbols, _target_kind)
    adapter, kinds = get_adapter(arch), _KINDS[arch]
    sites = []
    for offset, symbol, number in rows:
        if number not in kinds or symbol not in symbols:
            where = f"{section.name}+{offset:#x}"
            raise FormatError(f"{where}: bad relocation {number} or symbol {symbol}")
        kind = kinds[number]
        width = len(adapter.reloc_field(kind, offset)[1])
        addend = int.from_bytes(section.read(offset, width), "little", signed=True)
        target = symbols[symbol]
        default = target.weak_default if target.section_index is None else None
        sites.append(
            RelocSite(offset, kind, _target_kind(target), target.name, addend, weak_default=default)
        )
    return tuple(sorted(sites, key=lambda site: site.offset))


def import_member_unit(data: bytes, binary_id: str = "", build_id: str = "") -> ObjectUnit:
    """The names that a short import record in a .lib defines; it has no code of its own."""
    machine = struct.unpack_from("<H", data, 6)[0]
    if machine not in MACHINES:
        raise FormatError(f"import record for unsupported machine {machine:#06x}")
    name = c_string(data, 20, "import name")
    is_code = not struct.unpack_from("<H", data, 18)[0] & 3
    names = [f"__imp_{name}", *([name] if is_code else [])]
    return ObjectUnit(
        format_name="coff_import",
        arch=MACHINES[machine],
        endianness=byte_order(MACHINES[machine]),
        sections=(),
        symbols=tuple(SymbolDef(n, None, None, 0, 0, 0, "import") for n in names),
        relocs_by_section={},
        build_id=build_id,
        binary_id=binary_id,
    )
