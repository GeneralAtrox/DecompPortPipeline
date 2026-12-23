"""PowerPC traceback tables: the name and extent a compiler records after each function.

A table starts with a zero word, which no PowerPC instruction is, then eight bytes of flags and
the optional fields that the flags announce. Only tables that say how far back the function starts
are reported, because without that they give no extent.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

_HAS_TB_OFFSET, _HAS_CONTROLLED = 0x20, 0x08  # first flag byte
_INTERRUPT_HANDLER, _NAME_PRESENT = 0x80, 0x40  # second flag byte
_LAST_LANGUAGE = 13  # C, Fortran, Pascal ... C++ (9) ... assembler
_MAX_NAME = 4096
_MAX_CONTROLLED = 64


@dataclass(frozen=True, slots=True)
class TracebackFunction:
    name: str | None  # as stored, with the leading "." that names a function's code
    offset: int  # of the function, from the start of the scanned code
    size: int  # up to the table's zero word
    language: int
    table_end: int  # just past the table's last field


def traceback_functions(code: bytes) -> list[TracebackFunction]:
    """Every function that a table describes, in code order.

    A function never reaches back into the previous table, so a zero word that only looks like
    the start of a table is rejected.
    """
    found: list[TracebackFunction] = []
    floor = 0
    position = code.find(b"\0\0\0\0")
    while position >= 0:
        if position % 4:
            position = code.find(b"\0\0\0\0", position + 4 - position % 4)
            continue
        table = _table_at(code, position, floor)
        if table:
            found.append(table)
            floor = (table.table_end + 3) & ~3
            position = code.find(b"\0\0\0\0", floor)
        else:
            position = code.find(b"\0\0\0\0", position + 4)
    return found


def _table_at(code: bytes, zero: int, floor: int) -> TracebackFunction | None:
    at = zero + 4
    if at + 8 > len(code):
        return None
    version, language, flags, more = code[at : at + 4]
    if version or language > _LAST_LANGUAGE or not flags & _HAS_TB_OFFSET:
        return None
    fixed_parms, float_parms = code[at + 6], code[at + 7] >> 1
    at += 8
    if fixed_parms or float_parms:
        at += 4  # parameter types
    if at + 4 > len(code):
        return None
    (back,) = struct.unpack_from(">I", code, at)
    at += 4
    if not back or back % 4 or back > zero - floor:
        return None
    if more & _INTERRUPT_HANDLER:
        at += 4  # handler mask
    if flags & _HAS_CONTROLLED:
        if at + 4 > len(code):
            return None
        (count,) = struct.unpack_from(">I", code, at)
        if count > _MAX_CONTROLLED:
            return None
        at += 4 + 4 * count
    name = None
    if more & _NAME_PRESENT:
        if at + 2 > len(code):
            return None
        (length,) = struct.unpack_from(">H", code, at)
        raw = code[at + 2 : at + 2 + length]
        if not 0 < length <= _MAX_NAME or len(raw) != length:
            return None
        if any(not 0x20 <= byte < 0x7F for byte in raw):
            return None
        name = raw.decode("ascii")
        at += 2 + length
    if at > len(code):
        return None
    return TracebackFunction(name, zero - back, back, language, at)
