"""GameCube and Wii .dol programs and .rel modules, and Wii U .rpx/.rpl."""
from __future__ import annotations

import struct
import zlib
from typing import Iterator

from elftools.elf.enums import ENUM_RELOC_TYPE_PPC

from arch import ArchError
from arch.ppc import instruction_offset_ok, relocation_width
from core.schema import RelocSite
from formats.base import BinaryImage, FormatError, SectionView, address_site, take
from formats.elf import SectionHeader, parse_elf_image, stored_bytes

ARCH = "ppc_32_be"
_DOL_HEADER = 0x100
_DOL_NAMES = [f".text{i}" for i in range(7)] + [f".data{i}" for i in range(11)]
_RAM = (range(0x80000000, 0x81800000), range(0x90000000, 0x94000000))  # MEM1, Wii MEM2

_REL_HEADER_SIZES = {1: 0x40, 2: 0x48, 3: 0x4C}
_REL_KINDS = {
    number: name for name, number in ENUM_RELOC_TYPE_PPC.items() if isinstance(number, int)
}
_REL_NONE, _REL_SKIP, _REL_SECTION, _REL_END, _REL_MARK = 0, 201, 202, 203, 204

_RPL_OSABI = 0xCA
_SHF_RPL_ZLIB = 0x08000000


def _in_ram(address: int, size: int) -> bool:
    return any(address in bank and address + size <= bank.stop for bank in _RAM)


def is_dol(data: bytes) -> bool:
    """A .dol has no signature: check that the header describes a program loaded into RAM."""
    if len(data) < _DOL_HEADER:
        return False
    fields = struct.unpack_from(">57I", data)
    offsets, addresses, sizes, entry = fields[:18], fields[18:36], fields[36:54], fields[56]
    used = [row for row in zip(offsets, addresses, sizes) if row[2]]
    spans = sorted((a, a + s) for _, a, s in used)
    return (
        bool(used)
        and all(o >= _DOL_HEADER and o + s <= len(data) and _in_ram(a, s) for o, a, s in used)
        and all(end <= start for (_, end), (start, _) in zip(spans, spans[1:]))
        and (not fields[55] or _in_ram(fields[54], fields[55]))
        and any(a <= entry < a + s for a, s in zip(addresses[:7], sizes[:7]))
    )


def parse_dol(data: bytes, binary_id: str = "", build_id: str = "") -> BinaryImage:
    """The .bss range may surround small data sections, which are listed first and so win."""
    if not is_dol(data):
        raise FormatError("not a .dol: its header does not describe a program in RAM")
    fields = struct.unpack_from(">57I", data)
    sections = [
        SectionView(
            index=index,
            name=name,
            va=fields[18 + index],
            size=fields[36 + index],
            file_offset=fields[index],
            data=take(data, fields[index], fields[36 + index], name),
            executable=index < 7,
            access_known=False,
        )
        for index, name in enumerate(_DOL_NAMES)
        if fields[36 + index]
    ]
    bss_va, bss_size, entry = fields[54:57]
    if bss_size:
        sections.append(SectionView(len(_DOL_NAMES), ".bss", bss_va, bss_size, 0, b"", bss=True))
    return BinaryImage(
        format_name="dol",
        arch=ARCH,
        endianness="big",
        sections=tuple(sections),
        entry_point=entry,
        build_id=build_id,
        binary_id=binary_id,
    )


def is_rel(data: bytes) -> bool:
    """A .rel has no signature either; its link fields are zero and its version sets its size."""
    if len(data) < 0x40:
        return False
    _, following, previous, count, table = struct.unpack_from(">5I", data)
    (version,) = struct.unpack_from(">I", data, 0x1C)
    size = _REL_HEADER_SIZES.get(version)
    return bool(size and count and following == previous == 0 and size <= table < len(data))


def parse_rel(data: bytes, binary_id: str = "", build_id: str = "") -> BinaryImage:
    """A module that the game places at run time.

    Until then nothing has an address, so addresses here are file offsets, and .bss follows the
    end of the file.
    """
    if not is_rel(data):
        raise FormatError("not a .rel module")
    module, _, _, count, table = struct.unpack_from(">5I", data)
    bss_size, _, imports, imports_size = struct.unpack_from(">4I", data, 0x20)
    if imports_size % 8 or imports + imports_size > len(data):
        raise FormatError("invalid REL import table extent")
    sections: dict[int, SectionView] = {}
    bss_va = (len(data) + 31) & ~31
    for index in range(count):
        start, size = struct.unpack(">II", take(data, table + 8 * index, 8, "section table"))
        if not size:
            continue
        executable, start = bool(start & 1), start & ~1
        is_bss = not start
        if is_bss and size != bss_size:
            raise FormatError(f"section {index} has {size:#x} bytes of .bss, not {bss_size:#x}")
        sections[index] = SectionView(
            index=index,
            name=".bss" if is_bss else f".{'text' if executable else 'data'}{index}",
            va=bss_va if is_bss else start,
            size=size,
            file_offset=start,
            data=b"" if is_bss else take(data, start, size, f"section {index}"),
            executable=executable,
            bss=is_bss,
            access_known=is_bss,
        )
    entry_point = None
    for i, name in enumerate(("prolog", "epilog", "unresolved")):
        index = data[0x30 + i]
        offset, = struct.unpack_from(">I", data, 0x34 + i * 4)
        if index == offset == 0:
            continue  # absent
        section = sections.get(index)
        if not section or section.bss or not section.executable or offset >= section.size:
            raise FormatError(f"invalid REL {name} in section {index} at {offset:#x}")
        if i == 0:
            entry_point = section.va + offset
    fixups = []
    for entry in range(imports, imports + imports_size, 8):
        source, position = struct.unpack(">II", take(data, entry, 8, "import table"))
        fixups += _rel_fixups(data, position, sections, source, module)
    return BinaryImage(
        format_name="rel",
        arch=ARCH,
        endianness="big",
        sections=tuple(sections.values()),
        entry_point=entry_point,
        fixups=tuple(sorted(fixups, key=lambda item: item[0])),
        build_id=build_id,
        binary_id=binary_id,
    )


def _rel_fixups(
    data: bytes, position: int, sections: dict[int, SectionView], source: int, module: int
) -> Iterator[tuple[int, RelocSite]]:
    """The relocations against one module: 0 is the main program, whose addresses are final."""
    section, offset = None, 0
    while True:
        row = take(data, position, 8, "relocation")
        distance, number, target_section, addend = struct.unpack(">HBBI", row)
        position += 8
        offset += distance
        if number == _REL_END:
            return
        if number == _REL_SECTION:
            section, offset = sections.get(target_section), 0
            if section is None:
                raise FormatError(f"relocations for section {target_section}, which is empty")
            continue
        if number in (_REL_NONE, _REL_SKIP, _REL_MARK):
            continue
        if section is None or number not in _REL_KINDS:
            raise FormatError(f"bad relocation of type {number} at {position - 8:#x}")
        kind, va = _REL_KINDS[number], section.va + offset
        try:
            width = relocation_width(kind)
        except ArchError as error:
            raise FormatError(str(error)) from error
        if offset + width > section.size:
            raise FormatError(f"{kind} at {offset:#x} exceeds section {section.index}")
        if source == 0:
            site = address_site(0, kind, addend)
        elif source == module:
            if target_section not in sections:
                raise FormatError(f"relocation at {va:#x} targets empty section {target_section}")
            site = address_site(0, kind, sections[target_section].va + addend)
        else:
            name = f"module{source}:section{target_section}"
            site = RelocSite(0, kind, "extern", name, addend)
        # Retain the actual byte range for overlap checks, even for an invalid instruction field.
        if section.executable and not instruction_offset_ok(kind, offset):
            site = RelocSite(0, kind, "invalid", "misaligned REL field")
        yield va, site


def is_rpx(data: bytes) -> bool:
    return data[:4] == b"\x7fELF" and data[7:8] == bytes([_RPL_OSABI])


def _rpl_section(data: bytes, header: SectionHeader) -> bytes:
    """Section content; compressed ones start with their real size."""
    stored = stored_bytes(data, header)
    if not header.flags & _SHF_RPL_ZLIB:
        return stored
    size = int.from_bytes(take(stored, 0, 4, "compressed section size"), "big")
    inflater = zlib.decompressobj()
    try:
        content = inflater.decompress(stored[4:], size + 1)
    except zlib.error as error:
        raise FormatError(f"damaged compressed section: {error}") from error
    if len(content) != size or not inflater.eof:
        raise FormatError(f"compressed section holds {len(content)} bytes, expected {size}")
    return content


def parse_rpx(data: bytes, binary_id: str = "", build_id: str = "") -> BinaryImage:
    if not is_rpx(data):
        raise FormatError("not a Wii U .rpx or .rpl")
    return parse_elf_image(data, binary_id, build_id, "rpx", _rpl_section)
