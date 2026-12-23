"""An object file laid out as if linked, so the program scanners can read it."""
from __future__ import annotations

from formats.base import BinaryImage, SectionView, SymbolDef
from formats.object_unit import ObjectUnit

_BASE, _EXTERN, _ALIGN = 0x10000000, 0x70000000, 16
_PC_RELATIVE = ("REL32", "PC32", "PLT32")
_IMAGE_RELATIVE = ("DIR32NB", "ADDR32NB")
_ABSOLUTE = ("DIR32", "ADDR32", "ADDR64", "R_386_32", "R_X86_64_32", "R_X86_64_32S",
             "R_X86_64_64", "R_PPC_ADDR32", "R_MIPS_32", "R_ARM_ABS32")  # fmt: skip


def _layout(unit: ObjectUnit) -> dict[int, int]:
    addresses, at = {}, _BASE
    for section in unit.sections:
        addresses[section.index] = at
        at += (section.size + _ALIGN) // _ALIGN * _ALIGN
    return addresses


def image_from_unit(unit: ObjectUnit) -> BinaryImage:
    """Sections get addresses of their own and every address field that is understood is filled."""
    addresses = _layout(unit)
    order = "little" if unit.endianness == "little" else "big"
    symbols: dict[str, SymbolDef] = {}
    externals = 0
    for symbol in sorted(unit.symbols, key=lambda s: s.section_index is None):
        if symbol.name in symbols:
            continue
        if symbol.section_index is None:
            va = _EXTERN + _ALIGN * externals
            externals += 1
        else:
            va = addresses[symbol.section_index] + symbol.offset
        symbols[symbol.name] = SymbolDef(
            symbol.name, symbol.section, symbol.section_index, symbol.offset, va, symbol.size,
            symbol.storage_class, symbol.is_function,
        )  # fmt: skip
    sections = []
    for section in unit.sections:
        data = bytearray(section.data)
        base = addresses[section.index]
        for reloc in unit.relocs_by_section.get(section.index, ()):
            target = symbols.get(reloc.target_name)
            if target is None:
                continue
            width = 8 if reloc.kind.endswith(("ADDR64", "X86_64_64")) else 4
            value = target.va + reloc.addend
            if reloc.kind.endswith(_IMAGE_RELATIVE):
                value -= _BASE
            elif any(tag in reloc.kind for tag in _PC_RELATIVE):
                end = 4 if unit.format_name != "elf" or section.executable else 0
                value -= base + reloc.offset + end
            elif not reloc.kind.endswith(_ABSOLUTE):
                continue
            if reloc.offset + width <= len(data):
                value &= (1 << 8 * width) - 1
                data[reloc.offset : reloc.offset + width] = value.to_bytes(width, order)
        sections.append(
            SectionView(
                section.index, section.name, base, section.size, section.file_offset,
                bytes(data), section.executable, section.readonly, section.bss,
            )  # fmt: skip
        )
    return BinaryImage(
        format_name=unit.format_name,
        arch=unit.arch,
        endianness=unit.endianness,
        sections=tuple(sections),
        symbols=tuple(symbols.values()),
        build_id=unit.build_id,
        binary_id=unit.binary_id,
    )
