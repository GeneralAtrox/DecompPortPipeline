"""ELF objects, archives and linked images, 32/64-bit and either byte order."""
from __future__ import annotations

import functools
import io
import struct
from dataclasses import dataclass, replace
from typing import Callable, Iterator, TypeVar

from elftools.common.exceptions import ELFError
from elftools.construct import ConstructError
from elftools.elf import enums
from elftools.elf.elffile import ELFFile

from arch import ArchError, get_adapter, has_adapter
from arch.ppc import normalize_ppc_sda21
from core.schema import RelocSite
from formats.archive import archive_members
from formats.base import (
    READ_ONLY_NAMES, BinaryImage, Endianness, FormatError, SectionView, StorageClass, SymbolDef,
    address_site, bad_site_offsets, c_string, take,
)
from formats.elf_addends import implicit_addends
from formats.elf_sh import SH_ARCHES, SH_KINDS, SH_MARKERS, data_offsets, sh_object, sh_rows
from formats.object_unit import ObjectUnit, with_sizes, with_unique_names

MAGIC, _ET_REL = b"\x7fELF", 1
# e_machine: (arch prefix, relocation names), then a suffix for word size and byte order
_MACHINES = {
    3: ("x86", enums.ENUM_RELOC_TYPE_i386),
    8: ("mips", {**enums.ENUM_RELOC_TYPE_MIPS, "R_MIPS_DVP_27_S4": 123}),
    20: ("ppc", enums.ENUM_RELOC_TYPE_PPC),
    21: ("ppc", enums.ENUM_RELOC_TYPE_PPC64),
    40: ("arm", enums.ENUM_RELOC_TYPE_ARM),
    42: ("sh", SH_KINDS),
    62: ("x86", enums.ENUM_RELOC_TYPE_x64),
    183: ("arm", {**enums.ENUM_RELOC_TYPE_AARCH64, "R_AARCH64_LDST128_ABS_LO12_NC": 299}),
}
_PCREL_BIAS = {
    "R_ARM_CALL": 8, "R_ARM_JUMP24": 8, "R_ARM_LDR_PC_G0": 8,
    "R_ARM_THM_CALL": 4, "R_ARM_THM_JUMP24": 4, "R_ARM_THM_PC8": 4, "R_ARM_THM_PC12": 4,
    "R_ARM_THM_JUMP11": 4, "R_ARM_THM_JUMP8": 4,
    "R_MIPS_PC16": 4,  # branches count from the address of the delay slot
    "R_386_PC32": 4, "R_386_PLT32": 4, "R_386_PC16": 2, "R_386_PC8": 1,
    "R_X86_64_PC32": 4, "R_X86_64_PLT32": 4, "R_X86_64_GOTPCREL": 4, "R_X86_64_GOTPCRELX": 4,
    "R_X86_64_REX_GOTPCRELX": 4, "R_X86_64_PC16": 2, "R_X86_64_PC8": 1,
}  # fmt: skip

_SHT_SYMTAB, _SHT_RELA, _SHT_NOBITS, _SHT_REL, _SHT_DYNSYM, _SHT_SYMTAB_SHNDX = 2, 4, 8, 9, 11, 18
_SHF_WRITE, _SHF_ALLOC, _SHF_EXEC, _SHF_MERGE, _SHF_STRINGS, _SHF_GROUP = 1, 2, 4, 16, 32, 0x200
_SHN_LORESERVE, _SHN_ABS, _SHN_COMMON, _SHN_XINDEX = 0xFF00, 0xFFF1, 0xFFF2, 0xFFFF
_STT_FUNC, _STT_SECTION, _STT_FILE = 2, 3, 4
_STB_LOCAL, _STB_WEAK = 0, 2
_DAMAGE = (
    struct.error, IndexError, KeyError, ValueError, TypeError, AttributeError, OverflowError,
    MemoryError, ELFError, ConstructError,
)  # fmt: skip


@dataclass(frozen=True)
class SectionHeader:
    name_offset: int
    type: int
    flags: int
    va: int
    offset: int
    size: int
    link: int
    info: int
    align: int
    entry_size: int


Row = tuple[int, str, int, int | None]  # offset or address, kind, symbol index, addend
SectionReader = Callable[[bytes, SectionHeader], bytes]


def stored_bytes(data: bytes, header: SectionHeader) -> bytes:
    return take(data, header.offset, header.size, "ELF section")


T = TypeVar("T")


def _damage_is_format_error(parse: Callable[..., T]) -> Callable[..., T]:
    """Whatever a damaged table makes pyelftools or the reader raise, callers see FormatError."""

    @functools.wraps(parse)
    def wrapper(*args, **kwargs) -> T:
        try:
            return parse(*args, **kwargs)
        except (FormatError, ArchError):
            raise
        except _DAMAGE as error:
            raise FormatError(f"damaged ELF file: {error!r}") from error

    return wrapper


class _ElfReader:
    """The tables of one file. `read` returns a section's content, for formats that compress it."""

    def __init__(self, data: bytes, read: SectionReader) -> None:
        self.elf = ELFFile(io.BytesIO(data))
        self.header = self.elf.header
        self.wide = self.elf.elfclass == 64
        self.endian = "<" if self.elf.little_endian else ">"
        self.endianness: Endianness = "little" if self.elf.little_endian else "big"
        self.arch, self.kinds = self._machine(data)
        self.headers = self._section_headers(data)
        self._data, self._read = data, read
        self._contents: dict[int, bytes] = {}
        self.markers: list[tuple[int, int, str]] = []  # of SuperH: section, offset, kind

    def _machine(self, data: bytes) -> tuple[str, dict[int, str]]:
        (number,) = struct.unpack_from(f"{self.endian}H", data, 18)
        if number not in _MACHINES or number == 8 and self.wide:
            raise FormatError(f"ELF machine {number} ({self.elf.elfclass}-bit) is not supported")
        family, names = _MACHINES[number]
        suffix = "" if family == "x86" else "_le" if self.elf.little_endian else "_be"
        kinds = {value: name for name, value in names.items() if isinstance(value, int)}
        if number == 183 and self.wide:  # pyelftools 0.33 labels 1031 and 1032 as 32-bit TLS.
            kinds.update({1031: "R_AARCH64_TLSDESC", 1032: "R_AARCH64_IRELATIVE"})
        arch = SH_ARCHES[self.endianness] if family == "sh" else f"{family}_{self.elf.elfclass}{suffix}"
        return arch, kinds

    def _section_headers(self, data: bytes) -> list[SectionHeader]:
        if not self.header.e_shoff:
            return []
        layout = struct.Struct(self.endian + ("IIQQQQIIQQ" if self.wide else "10I"))
        at, step = self.header.e_shoff, self.header.e_shentsize
        first = SectionHeader(*layout.unpack_from(data, at))
        count = self.header.e_shnum or first.size
        return [SectionHeader(*layout.unpack_from(data, at + step * i)) for i in range(count)]

    def content(self, index: int) -> bytes:
        if index not in self._contents:
            header = self.headers[index]
            is_bss = header.type == _SHT_NOBITS
            self._contents[index] = b"" if is_bss else self._read(self._data, header)
        return self._contents[index]

    def sections(self) -> dict[int, SectionView]:
        """Sections that are loaded into memory, by section number."""
        names = self.header.e_shstrndx
        if names == _SHN_XINDEX:
            names = self.headers[0].link
        views = {}
        for index, header in enumerate(self.headers):
            if not header.flags & _SHF_ALLOC or header.type == 0:
                continue
            content, bss = self.content(index), header.type == _SHT_NOBITS
            writable = header.flags & _SHF_WRITE
            name = c_string(self.content(names), header.name_offset, "section name")
            views[index] = SectionView(
                index=index,
                name=name,
                va=header.va,
                alignment=header.align,
                size=header.size if bss else len(content),
                file_offset=header.offset,
                data=content,
                executable=bool(header.flags & _SHF_EXEC),
                readonly=not bss and (not writable or name in READ_ONLY_NAMES),
                bss=bss,
                is_comdat=bool(header.flags & _SHF_GROUP),
                entry_size=header.entry_size if header.flags & _SHF_MERGE else 0,
                is_strings=bool(header.flags & _SHF_STRINGS),
                is_replaceable=bool(header.flags & _SHF_GROUP),
            )
        return views

    def symbols(self, table: int, sections: dict[int, SectionView]) -> dict[int, SymbolDef]:
        """Symbols by index, without file names and symbols of sections that are not loaded."""
        header = self.headers[table]
        strings = self.content(header.link)
        extended = self._extended_indexes(table)
        relocatable = self.header.e_type == "ET_REL"
        layout = struct.Struct(self.endian + ("IBBHQQ" if self.wide else "IIIBBH"))
        symbols = {}
        for index, row in enumerate(layout.iter_unpack(self.content(table))):
            if self.wide:
                name, info, _, number, value, size = row
            else:
                name, value, size, info, _, number = row
            if number == _SHN_XINDEX:
                number = extended[index]
            elif number >= _SHN_LORESERVE and number != _SHN_ABS:
                number = _SHN_COMMON  # compilers add their own small-data commons
            binding, kind = info >> 4, info & 15
            section = sections.get(number)
            if kind == _STT_FILE or section is None and 0 < number < len(self.headers):
                continue
            storage: StorageClass = "static" if binding == _STB_LOCAL else "external"
            if section is None:
                storage = {_SHN_ABS: "absolute", _SHN_COMMON: "common"}.get(number, "undefined")
            elif kind == _STT_SECTION:
                storage, size = "section", 0
            text = c_string(strings, name, "symbol name") if name else ""
            base = section.va if section else 0
            thumb = self.header.e_machine == "EM_ARM" and kind == _STT_FUNC and bool(value & 1)
            if thumb:
                value &= ~1
            offset = value if relocatable else value - base
            symbols[index] = SymbolDef(
                name=text or (section.name if section else ""),
                section=section.name if section else None,
                section_index=section.index if section else None,
                offset=offset,
                va=base + offset,
                size=size,
                storage_class=storage,
                is_function=kind == _STT_FUNC, is_thumb=thumb,
                is_comdat=bool(section and section.is_comdat),
                is_weak=binding == _STB_WEAK,
            )
        return symbols

    def _extended_indexes(self, table: int) -> tuple[int, ...]:
        for index, header in enumerate(self.headers):
            if header.type == _SHT_SYMTAB_SHNDX and header.link == table:
                content = self.content(index)
                return struct.unpack(f"{self.endian}{len(content) // 4}I", content)
        return ()

    def tables(self, *types: int) -> Iterator[int]:
        return (index for index, header in enumerate(self.headers) if header.type in types)

    def relocs(self, table: int) -> list[Row]:
        """The rows of one relocation section; `in_section` completes their addends."""
        has_addend = self.headers[table].type == _SHT_RELA
        letters = ("QQ" if self.wide else "II") + ("qi"[not self.wide] if has_addend else "")
        found, shift = [], 32 if self.wide else 8
        for offset, info, *addend in struct.iter_unpack(self.endian + letters, self.content(table)):
            number = info & ((1 << shift) - 1)
            if number == 0:
                continue
            if number not in self.kinds:
                raise FormatError(f"unknown {self.arch} relocation type {number} at {offset:#x}")
            if self.kinds[number] in SH_MARKERS:
                self.markers.append((self.headers[table].info, offset, self.kinds[number]))
                continue
            found.append((offset, self.kinds[number], info >> shift, *(addend or (None,))))
        return found

    def check_relocs(self, sections: dict[int, SectionView], relocs: dict[int, list[RelocSite]]) -> None:
        if not has_adapter(self.arch):
            return
        adapter = get_adapter(self.arch)
        for number, sites in relocs.items():
            section = sections[number]
            base = 0 if self.header.e_type == "ET_REL" else section.va
            if bad := bad_site_offsets(adapter, sites, section.size, base):
                raise FormatError(f"invalid or overlapping relocation at {section.name}+{min(bad):#x}")

    def in_section(self, rows: list[Row], section: SectionView) -> list[tuple[int, str, int, int]]:
        """Section-relative offsets and addends, with PC-relative bias and GC 1.2.5 SDA21 aligned."""
        if self.header.e_type != "ET_REL":
            rows = [(va - section.va, *rest) for va, *rest in rows]
        if self.arch in SH_ARCHES.values():
            return sh_rows(rows, section.data, self.endian, self.header.e_type == "ET_REL")
        if rows and rows[0][3] is None:
            places = [row[:3] for row in rows]
            addends = implicit_addends(self.arch, self.endian, section.data, places)
            rows = [(*place, addend) for place, addend in zip(places, addends)]
        if section.executable:
            if self.arch == "ppc_32_be":
                rows = normalize_ppc_sda21(rows, section.data, linked=self.header.e_type != "ET_REL")
            rows = [(*row[:3], row[3] + _PCREL_BIAS.get(row[1], 0)) for row in rows]
        return rows


@_damage_is_format_error
def parse_elf_object(data: bytes, binary_id: str = "", build_id: str = "") -> ObjectUnit:
    reader = _ElfReader(data, stored_bytes)
    if reader.header.e_type != "ET_REL":
        raise FormatError("a linked ELF file, not an object; use load_binary")
    sections = reader.sections()
    tables = list(reader.tables(_SHT_SYMTAB))
    symbols = reader.symbols(tables[0], sections) if tables else {}
    rows: list[tuple[SectionView, list[Row]]] = []
    fields: dict[int, list[int]] = {}
    for table in reader.tables(_SHT_RELA, _SHT_REL):
        if target := sections.get(reader.headers[table].info):  # the others are debug information
            rows.append((target, reader.relocs(table)))
            fields.setdefault(target.index, []).extend(data_offsets(rows[-1][1]))
    fields = {index: sorted(offsets) for index, offsets in fields.items()}
    symbols = with_unique_names(with_sizes(symbols, sections, reader.arch, fields))
    relocs: dict[int, list[RelocSite]] = {}
    for target, found in rows:
        sites = relocs.setdefault(target.index, [])
        for offset, kind, index, addend in reader.in_section(found, target):
            if index not in symbols:
                raise FormatError(f"{target.name}+{offset:#x} refers to missing symbol {index}")
            symbol = symbols[index]
            state = symbol.storage_class if symbol.section_index is None else "defined"
            state = "extern" if state in ("undefined", "common") else state
            sites.append(RelocSite(offset, kind, state, symbol.name, addend))
    reader.check_relocs(sections, relocs)
    unit = ObjectUnit(
        format_name="elf",
        arch=reader.arch,
        endianness=reader.endianness,
        sections=tuple(sections.values()),
        symbols=tuple(symbols.values()),
        relocs_by_section={
            index: tuple(sorted(sites, key=lambda site: site.offset))
            for index, sites in relocs.items()
        },
        build_id=build_id,
        binary_id=binary_id,
    )
    return sh_object(unit, reader.markers) if unit.arch in SH_ARCHES.values() else unit


def parse_elf_archive(data: bytes, binary_id: str = "", build_id: str = "") -> list[ObjectUnit]:
    """Every member of a .a; each unit's binary_id is `library(member)`."""
    return [
        parse_elf_object(content, f"{binary_id}({name})", build_id)
        for name, content in archive_members(data)
    ]


@_damage_is_format_error
def parse_elf_image(
    data: bytes, binary_id: str = "", build_id: str = "",
    format_name: str = "elf",
    read: SectionReader = stored_bytes,
) -> BinaryImage:
    """A linked ELF file. Without section headers, its loadable segments are the sections."""
    reader = _ElfReader(data, read)
    if reader.header.e_type == "ET_REL":
        raise FormatError("an ELF object, not a linked file; use load_object")
    sections = reader.sections() or dict(_segments(reader, data))
    tables = [*reader.tables(_SHT_SYMTAB), *reader.tables(_SHT_DYNSYM)]
    arm = reader.header.e_machine == "EM_ARM"
    relocations = list(reader.tables(_SHT_RELA, _SHT_REL))
    needed = {reader.headers[i].link for i in relocations}
    symbols = {i: reader.symbols(i, sections) for i in tables if arm or i == tables[0] or i in needed}
    # Prefer .symtab for names, but even unnamed ARM functions in either table establish mode.
    visible = (s for i, rows in symbols.items() for s in rows.values()
               if (i == tables[0] and s.name) or (arm and s.is_function and
                   (s.section_index is not None or s.storage_class == "absolute")))
    writes: dict[int, list[RelocSite]] = {}
    for table in relocations:
        linked = symbols.get(reader.headers[table].link, {})
        _image_fixups(reader, table, sections, linked, writes)
    reader.check_relocs(sections, writes)
    fixups = ((sections[i].va + s.offset, replace(s, offset=0)) for i in writes for s in writes[i])
    return BinaryImage(
        format_name=format_name, arch=reader.arch, endianness=reader.endianness,
        sections=tuple(sections.values()), entry_point=reader.header.e_entry or None,
        symbols=tuple(visible),
        fixups=tuple(sorted(fixups, key=lambda item: item[0])),
        build_id=build_id, binary_id=binary_id,
    )


def _segments(reader: _ElfReader, data: bytes) -> Iterator[tuple[int, SectionView]]:
    for index, segment in enumerate(reader.elf.iter_segments("PT_LOAD"), 1):
        header, flags = segment.header, segment.header.p_flags
        content = take(data, header.p_offset, header.p_filesz, "ELF segment")
        yield index, SectionView(
            index=index,
            name=f"LOAD{index}",
            va=header.p_vaddr,
            size=header.p_memsz,
            file_offset=header.p_offset,
            data=content,
            executable=bool(flags & 1),
            readonly=not flags & 2,
            bss=not header.p_filesz,
        )


def _image_fixups(
    reader: _ElfReader, table: int, sections: dict[int, SectionView], symbols: dict[int, SymbolDef],
    writes: dict[int, list[RelocSite]],
) -> None:
    """Respect sh_info when present. Dynamic tables can span multiple loaded sections."""
    number = reader.headers[table].info
    if number and not reader.headers[number].flags & _SHF_ALLOC:
        return  # debug information
    targets = [sections[number]] if number else sections.values()
    rows = reader.relocs(table)
    for section in targets:
        inside = [row for row in rows if section.va <= row[0] < section.va + section.size]
        if not inside:
            continue
        rows = [row for row in rows if not section.va <= row[0] < section.va + section.size]
        sites = writes.setdefault(section.index, [])
        for offset, kind, index, addend in reader.in_section(inside, section):
            symbol = symbols.get(index)
            if symbol is None or symbol.storage_class == "section" or not symbol.name:
                sites.append(address_site(offset, kind, (symbol.va if symbol else 0) + addend))
            else:
                state = "extern" if symbol.section_index is None else "symbol"
                sites.append(RelocSite(offset, kind, state, symbol.name, addend))
    if rows:
        raise FormatError(f"relocation at {rows[0][0]:#x} outside its target section")
