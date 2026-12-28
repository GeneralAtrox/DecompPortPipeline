"""An object file that defines whatever an Xbox 360 unit lacks, so that the linker can finish.

The link is only read, so a stand-in need not do anything: a function returns, a variable is room
without contents. The variables have a section of their own, where nothing of the unit can be, so
an address in it is always one of theirs. The register save routines are the real ones, with their unwind records, because
the calls to them are compared by where in them they lead.
"""
from __future__ import annotations

import re
import struct
from typing import Iterable, Mapping

from formats.coff_ppc import MACHINE
from formats.object_unit import ObjectUnit
from formats.xenon_pdata import MILLICODE, MILLICODE_NAMES, PdataEntry, encode_info

_BLR = 0x4E800020
SOURCE = "stub.obj"  # what the linker's map calls it
SECTION = ".standin"  # of the variables
LEAD = 0x10000  # room before and after each: code uses addresses below a variable and beyond it
_MOST = 1 << 24  # for one of them
_ADDR32, _FUNCTION, _EXTERNAL, _STATIC = 2, 0x20, 2, 3
_TEXT_FLAGS, _ROOM_FLAGS, _PDATA_FLAGS = 0x60500020, 0xC0700080, 0x40300040  # aligned 16, 64, 4


def _symbol(place: int, value: int, section: int, kind: int, storage: int) -> bytes:
    return struct.pack("<IIIhHBB", 0, place, value, section, kind, storage, 0)


def stand_in_object(
    functions: Iterable[str], variables: Iterable[str], reach: Mapping[str, int] = {}
) -> bytes:
    """`reach` is how far from a variable the unit's addresses go, where that is known."""
    wanted = set(functions)
    code, names, records = b"", [], []
    if wanted & MILLICODE_NAMES:
        for prefix, (routine, entries) in MILLICODE.items():
            records.append((len(code), PdataEntry(0, 0, len(routine), False, False)))
            names += [(f"{prefix}{n}", len(code) + at, 1) for n, at in entries.items()]
            code += routine
    code += b"\0" * (-len(code) % 16)
    for name in sorted(wanted - MILLICODE_NAMES):
        names.append((name, len(code), 1))
        code += struct.pack(">4I", _BLR, 0, 0, 0)
    room = 0
    for name in sorted(set(variables) - wanted):
        names.append((name, room + LEAD, 2))
        room += 2 * LEAD + (min(reach.get(name, 0), _MOST) + 63 & ~63)
    unwind = b"".join(struct.pack(">II", at, encode_info(entry)) for at, entry in records)

    strings = bytearray(4)
    symbols = b"".join([_symbol(4, 0, 1, 0, _STATIC)])  # the start of the code, for the records
    strings += b"stand_in_code\0"
    for name, offset, section in names:
        kind = _FUNCTION if section == 1 else 0
        symbols += _symbol(len(strings), offset, section, kind, _EXTERNAL)
        strings += name.encode("utf-8", "surrogateescape") + b"\0"
    struct.pack_into("<I", strings, 0, len(strings))

    relocs = b"".join(struct.pack("<IIH", 8 * i, 0, _ADDR32) for i in range(len(records)))
    sections = [
        (b".text", code or struct.pack(">I", _BLR), b"", _TEXT_FLAGS),
        (SECTION.encode(), b"", b"", _ROOM_FLAGS),
    ]
    if records:
        sections.append((b".pdata", unwind, relocs, _PDATA_FLAGS))
    at = 20 + 40 * len(sections)
    head, body = b"", b""
    for name, content, own_relocs, flags in sections:
        place = at + len(body)
        body += content + own_relocs
        table = place + len(content) if own_relocs else 0
        is_room = flags == _ROOM_FLAGS
        size, place = (room or 4, 0) if is_room else (len(content), place)
        head += struct.pack("<8sIIIIIIHHI", name, 0, 0, size, place, table, 0,
                            len(own_relocs) // 10, 0, flags)  # fmt: skip
    top = struct.pack("<HHIIIHH", MACHINE, len(sections), 0, at + len(body), len(symbols) // 18, 0, 0)
    return top + head + body + symbols + bytes(strings)


def missing_names(unit: ObjectUnit) -> tuple[set[str], set[str]]:
    """(functions, variables) that a unit uses and does not define."""
    called = {
        site.target_name
        for sites in unit.relocs_by_section.values()
        for site in sites
        if site.kind.endswith("REL24")
    }
    missing = {s.name for s in unit.symbols if s.storage_class in ("undefined", "common")}
    missing -= {s.name for s in unit.symbols if s.section_index is not None}  # an object can have both
    functions = {n for n in missing if n in called or re.search(r"@@[A-Z]*[QYAEIMUWS]*A[A-Z@]*Z$", n)}
    return functions, (missing - functions) | {"_fltused"}


def reach_of(unit: ObjectUnit) -> dict[str, int]:
    """How far from each name the addresses go that the unit makes with it."""
    found: dict[str, int] = {}
    for sites in unit.relocs_by_section.values():
        for site in sites:
            found[site.target_name] = max(found.get(site.target_name, 0), abs(site.addend))
    return found
