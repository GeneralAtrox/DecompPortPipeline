"""An object file that defines whatever an Xbox 360 unit lacks, so that the linker can finish.

The link is only read, so a stand-in need not do anything: a function returns, a variable is a
block of zeros. The register save routines are the real ones, with their unwind records, because
the calls to them are compared by where in them they lead.
"""
from __future__ import annotations

import struct
from typing import Iterable

from formats.coff_ppc import MACHINE
from formats.xenon_pdata import MILLICODE, MILLICODE_NAMES, PdataEntry, encode_info

_BLR = 0x4E800020
_VARIABLE_SIZE = 256
_ADDR32, _FUNCTION, _EXTERNAL, _STATIC = 2, 0x20, 2, 3
_TEXT_FLAGS, _DATA_FLAGS, _PDATA_FLAGS = 0x60500020, 0xC0700040, 0x40300040  # aligned 16, 64, 4


def _symbol(place: int, value: int, section: int, kind: int, storage: int) -> bytes:
    return struct.pack("<IIIhHBB", 0, place, value, section, kind, storage, 0)


def stand_in_object(functions: Iterable[str], variables: Iterable[str]) -> bytes:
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
    data = b""
    for name in sorted(set(variables) - wanted):
        names.append((name, len(data), 2))
        data += bytes(_VARIABLE_SIZE)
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
        (b".data", data or bytes(4), b"", _DATA_FLAGS),
    ]
    if records:
        sections.append((b".pdata", unwind, relocs, _PDATA_FLAGS))
    at = 20 + 40 * len(sections)
    head, body = b"", b""
    for name, content, own_relocs, flags in sections:
        place = at + len(body)
        body += content + own_relocs
        table = place + len(content) if own_relocs else 0
        head += struct.pack("<8sIIIIIIHHI", name, 0, 0, len(content), place, table, 0,
                            len(own_relocs) // 10, 0, flags)  # fmt: skip
    top = struct.pack("<HHIIIHH", MACHINE, len(sections), 0, at + len(body), len(symbols) // 18, 0, 0)
    return top + head + body + symbols + bytes(strings)
