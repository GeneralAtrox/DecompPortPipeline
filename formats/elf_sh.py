"""What is special about SuperH in ELF: pyelftools has no names for its relocations, GNU as records
hints for the relaxing linker as relocations, and addends stand in the section as well.

The hints change no byte. They become marks of the object: where code and data start, and where
the entries of switch tables are, whose values the assembler has already worked out.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Iterable, Mapping, Sequence

from arch.sh import KINDS
from core.schema import RelocSite
from formats.base import FormatError
from formats.object_unit import ObjectUnit
from formats.sh_unit import Mark, ShObjectUnit, c_names, holds_data, signed

SH_ARCHES = {"big": "sh2_be", "little": "sh4_le"}
SH_KINDS = {
    "R_SH_NONE": 0, "R_SH_DIR32": 1, "R_SH_REL32": 2, "R_SH_DIR8WPN": 3, "R_SH_IND12W": 4,
    "R_SH_DIR8WPL": 5, "R_SH_DIR8WPZ": 6, "R_SH_DIR8BP": 7, "R_SH_DIR8W": 8, "R_SH_DIR8L": 9,
    "R_SH_SWITCH16": 25, "R_SH_SWITCH32": 26, "R_SH_USES": 27, "R_SH_COUNT": 28,
    "R_SH_ALIGN": 29, "R_SH_CODE": 30, "R_SH_DATA": 31, "R_SH_LABEL": 32, "R_SH_SWITCH8": 33,
}  # fmt: skip
# None for the hints that say nothing about the bytes
MARK_KINDS = {
    "R_SH_CODE": "code", "R_SH_DATA": "data", "R_SH_SWITCH8": "switch8",
    "R_SH_SWITCH16": "switch16", "R_SH_SWITCH32": "switch32",
    "R_SH_USES": None, "R_SH_COUNT": None, "R_SH_ALIGN": None, "R_SH_LABEL": None,
}  # fmt: skip
SH_MARKERS = frozenset(MARK_KINDS)


def data_offsets(rows: Iterable[tuple]) -> list[int]:
    """The offsets of (offset, kind, ...) rows; of SuperH only those that change a constant."""
    return [row[0] for row in rows if row[1] not in KINDS or holds_data(row[1])]


def in_place(kind: str, data: bytes, offset: int, endian: str) -> int:
    """What the field at `offset` adds: a constant, or the distance that a branch already has."""
    if kind not in KINDS or offset % 2 and KINDS[kind][0] != "abs8" and KINDS[kind][0] != "abs32":
        raise FormatError(f"cannot read the addend of {kind} at {offset:#x}")
    name, width, mask = KINDS[kind]
    if offset + width > len(data):
        raise FormatError(f"{kind} at {offset:#x} is outside its section")
    order = "big" if endian == ">" else "little"
    value = signed(int.from_bytes(data[offset : offset + width], order) & mask, mask.bit_length())
    return value if name not in ("branch12", "branch8") else 2 * value + 4


def sh_rows(
    rows: Sequence[tuple[int, str, int, int | None]], data: bytes, endian: str, relocatable: bool
) -> list[tuple[int, str, int, int]]:
    """Rows of one section with complete addends: a branch goes to the symbol plus its addend.

    GNU as fills in the field and may give an addend besides; the linker adds the two. In a linked
    file the field already has the final value, so the addend must be recorded there.
    """
    found = []
    for offset, kind, symbol, addend in rows:
        if kind not in KINDS:
            raise FormatError(f"SuperH relocation {kind} at {offset:#x} is not supported")
        if not relocatable and addend is None:
            raise FormatError(f"{kind} at {offset:#x} lost its addend when the file was linked")
        total = (addend or 0) if relocatable else addend
        if relocatable and KINDS[kind][0] != "pool":
            total += in_place(kind, data, offset, endian)
        found.append((offset, kind, symbol, signed(total, 32)))
    return found


def marks_of(markers: Iterable[tuple[int, int, str]]) -> dict[int, tuple[Mark, ...]]:
    """(section index, offset, kind) of each hint, as marks per section."""
    found: dict[int, set[Mark]] = {}
    for section, offset, kind in markers:
        if name := MARK_KINDS[kind]:
            found.setdefault(section, set()).add(Mark(offset, name))
    return {section: tuple(sorted(marks)) for section, marks in found.items()}


def sh_object(unit: ObjectUnit, markers: Iterable[tuple[int, int, str]]) -> ShObjectUnit:
    """`unit` with its marks and with names as in C. For the relaxing linker GNU as also records
    branches and loads inside one section; it has filled these in, so they are left out."""
    names = c_names(symbol.name for symbol in unit.symbols)
    home: Mapping[str, int | None] = {s.name: s.section_index for s in unit.symbols}
    relocs: dict[int, tuple[RelocSite, ...]] = {}
    for index, sites in unit.relocs_by_section.items():
        kept = []
        for site in sites:
            if not holds_data(site.kind) and home.get(site.target_name) == index:
                continue
            if KINDS[site.kind][0] == "pool":
                raise FormatError(f"load at {site.offset:#x} reads another section's constant")
            kept.append(replace(site, target_name=names[site.target_name]))
        relocs[index] = tuple(kept)
    loaded = {section.index for section in unit.sections}
    return ShObjectUnit(
        unit.format_name, unit.arch, unit.endianness, unit.sections,
        tuple(replace(symbol, name=names[symbol.name]) for symbol in unit.symbols),
        relocs, unit.build_id, unit.binary_id,
        marks={i: marks for i, marks in marks_of(markers).items() if i in loaded},
    )  # fmt: skip
