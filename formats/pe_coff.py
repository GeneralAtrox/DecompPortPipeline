"""Windows PE programs and DLLs, and the members of .lib archives."""
from __future__ import annotations

import dataclasses
import struct
from typing import Iterator

import pefile

from core.schema import RelocSite
from formats.archive import archive_members
from formats.base import (
    READ_ONLY_NAMES,
    BinaryImage,
    FormatError,
    SectionView,
    address_site,
)
from formats.coff_object import (
    MACHINES,
    import_member_unit,
    is_import_member,
    parse_coff_object as parse_coff_object,
)
from formats.coff_ppc import MACHINE as XENON_MACHINE
from formats.object_unit import ObjectUnit
from formats.win64_pdata import Win64PeImage, parse_pdata
from formats.xenon_pe import parse_xenon_pe

_CNT_CODE, _EXECUTE, _WRITE = 0x20, 0x20000000, 0x80000000
_DATA_NAMES = frozenset({".data", ".rdata", ".idata", ".edata", ".rsrc", ".reloc", ".tls"})
_BASE_RELOC_KINDS = {
    ("x86_32", 3): ("IMAGE_REL_I386_DIR32", 4),
    ("x86_64", 3): ("IMAGE_REL_AMD64_ADDR32", 4),
    ("x86_64", 10): ("IMAGE_REL_AMD64_ADDR64", 8),
}


def parse_lib(data: bytes, binary_id: str = "", build_id: str = "") -> list[ObjectUnit]:
    """Every member of a .lib; each unit's binary_id is `library(member)`."""
    return [
        (import_member_unit if is_import_member(content) else parse_coff_object)(
            content, f"{binary_id}({name})", build_id
        )
        for name, content in archive_members(data)
    ]


def parse_pe(data: bytes, binary_id: str = "", build_id: str = "") -> BinaryImage:
    with pefile.PE(data=data, fast_load=True) as pe:
        machine = pe.FILE_HEADER.Machine
        if machine == XENON_MACHINE:
            return parse_xenon_pe(data, binary_id, build_id)
        if machine not in MACHINES:
            raise FormatError(f"PE machine {machine:#06x} is not supported")
        arch, base = MACHINES[machine], pe.OPTIONAL_HEADER.ImageBase
        sections = tuple(_section_view(data, i, s, base) for i, s in enumerate(pe.sections, 1))
        entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if not any(section.executable for section in sections):
            sections = _unflagged_code(sections, base + entry if entry else None)
        magic, image_size = pe.OPTIONAL_HEADER.Magic, pe.OPTIONAL_HEADER.SizeOfImage
        directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if machine == 0x8664 and pe.OPTIONAL_HEADER.NumberOfRvaAndSizes >= 4 and len(directories) < 4:
            raise FormatError("truncated PE32+ exception directory")
        directory = directories[5] if len(directories) > 5 else None
    image = BinaryImage(
        format_name="pe",
        arch=arch,
        endianness="little",
        sections=sections,
        entry_point=base + entry if entry else None,
        build_id=build_id,
        binary_id=binary_id,
    )
    if machine == 0x8664:
        if magic != 0x20B:
            raise FormatError("AMD64 requires PE32+")
        image = Win64PeImage(**vars(image), base_va=base)
        if len(directories) > 3:
            eh = directories[3]
            pdata = parse_pdata(image, eh.VirtualAddress, eh.Size, image_size)
            image = dataclasses.replace(image, pdata=pdata)
    if directory is None or not directory.Size:
        return image
    table = image.read_va(base + directory.VirtualAddress, directory.Size)
    fixups = sorted(_base_relocs(image, table, base), key=lambda item: item[0])
    return dataclasses.replace(image, fixups=tuple(fixups))


def _section_view(data: bytes, index: int, header, base: int) -> SectionView:
    size = header.Misc_VirtualSize or header.SizeOfRawData
    stored = min(size, header.SizeOfRawData) if header.PointerToRawData else 0
    content = data[header.PointerToRawData :][:stored]
    if len(content) < stored:
        raise FormatError(f"section {index} runs past the end of the file")
    flags = header.Characteristics
    name = header.Name.rstrip(b"\0").decode("utf-8", "surrogateescape")
    # A dump from SafeDisc has its constants marked writable. By name they are not.
    is_constant = stored > 0 and name.casefold() in READ_ONLY_NAMES
    return SectionView(
        index=index,
        name=name,
        va=base + header.VirtualAddress,
        size=size,
        file_offset=header.PointerToRawData,
        data=content,
        executable=bool(flags & (_CNT_CODE | _EXECUTE)),
        readonly=is_constant or not flags & _WRITE,
        bss=not stored,
    )


def _unflagged_code(
    sections: tuple[SectionView, ...], entry: int | None
) -> tuple[SectionView, ...]:
    """The sections of a program that flags none of them as code, as one does that was dumped from
    SafeDisc: `.text` and the section with the entry point are code, and as such read-only. A file
    with neither, such as a DLL of resources, has none."""

    def is_code(section: SectionView) -> bool:
        if section.bss or section.name.casefold() in _DATA_NAMES:
            return False
        has_entry = entry is not None and section.va <= entry < section.va + section.size
        return has_entry or section.name.casefold() == ".text"

    return tuple(
        dataclasses.replace(s, executable=True, readonly=True) if is_code(s) else s for s in sections
    )


def _base_relocs(image: BinaryImage, table: bytes, base: int) -> Iterator[tuple[int, RelocSite]]:
    """Every absolute address in the image, from the records that let Windows rebase it."""
    position = 0
    while position < len(table):
        if position + 8 > len(table):
            raise FormatError(f"truncated base relocation header at {position:#x}")
        page, size = struct.unpack_from("<II", table, position)
        if size < 8 or size % 2 or position + size > len(table):
            raise FormatError(f"invalid base relocation block size {size} at {position:#x}")
        for (entry,) in struct.iter_unpack("<H", table[position + 8 : position + size]):
            number, va = entry >> 12, base + page + (entry & 0xFFF)
            if number == 0:
                continue
            if (image.arch, number) not in _BASE_RELOC_KINDS:
                raise FormatError(f"base relocation of unknown type {number} at {va:#x}")
            kind, width = _BASE_RELOC_KINDS[image.arch, number]
            yield va, address_site(0, kind, int.from_bytes(image.read_va(va, width), "little"))
        position += size
