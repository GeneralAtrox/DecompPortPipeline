"""What an object says for a debugger in .debug$S (/Z7, the C13 layout): the source file of each
function, and the variables that the source names. Program databases hold the same records."""
from __future__ import annotations

import struct
from typing import Iterator, NamedTuple

from formats.base import FormatError
from formats.object_unit import ObjectUnit

_DEBUG, _SIGNATURE = ".debug$S", b"\4\0\0\0"
_SYMBOLS, _LINES, _STRINGS, _CHECKSUMS = 0xF1, 0xF2, 0xF3, 0xF4
_PROCEDURES = frozenset({0x110F, 0x1110, 0x1146, 0x1147})
_OPENS = frozenset({0x1102, 0x1103, 0x1104, 0x1132, 0x114D, 0x115D})
_ENDS = frozenset({0x0006, 0x114E, 0x114F})
_VARIABLES = frozenset({0x110C, 0x110D})  # of the file, and of the program
_PLACE_IN_PROCEDURE, _PLACE_IN_VARIABLE, _NAME_IN_VARIABLE = 28, 4, 10
_PLACE_SIZE = 6  # an offset and a section


def variable_records(data: bytes, at: int, end: int) -> Iterator[tuple[str, int, int | None]]:
    """(name, where its address is, where the address of the function around it is) for each
    variable that has a fixed place, in the order of the records. Both are offsets in `data`.
    Raises FormatError for a record that is too short for what it is."""
    procedure, depth = None, 0
    while at + 4 <= end:
        length, kind = struct.unpack_from("<HH", data, at)
        body, following = at + 4, at + 2 + length
        if length < 2 or following > end:
            return
        needed = _PLACE_IN_PROCEDURE + _PLACE_SIZE if kind in _PROCEDURES else 0
        needed = _NAME_IN_VARIABLE if kind in _VARIABLES else needed
        if body + needed > following:
            raise FormatError(f"debug record {kind:#x} at {at:#x} has only {length} bytes")
        if kind in _PROCEDURES:
            procedure, depth = body + _PLACE_IN_PROCEDURE, 1
        elif kind in _OPENS:
            depth += procedure is not None
        elif kind in _ENDS and procedure is not None:
            depth -= 1
            procedure = procedure if depth else None
        elif kind in _VARIABLES:
            text = data[body + _NAME_IN_VARIABLE : following].split(b"\0")[0]
            yield text.decode("utf-8", "surrogateescape"), body + _PLACE_IN_VARIABLE, procedure
        at = following


def _parts(unit: ObjectUnit) -> Iterator[tuple[int, bytes, int, int, int]]:
    """(section, its contents, kind, start, size) of each part of the debug data."""
    for section in unit.sections:
        if section.name != _DEBUG or section.data[:4] != _SIGNATURE:
            continue
        at = 4
        while at + 8 <= len(section.data):
            kind, size = struct.unpack_from("<II", section.data, at)
            yield section.index, section.data, kind, at + 8, size
            at += 8 + (size + 3 & ~3)


def declared_variables(unit: ObjectUnit) -> tuple[tuple[str, str, str], ...]:
    """(symbol, name in the source, symbol of the function that it is in or ""), in the order of the
    records: that of the source, where the blocks inside a function come after its own variables."""
    found = {}
    for index, data, kind, start, size in _parts(unit):
        if kind != _SYMBOLS:
            continue
        places = unit.debug_places.get(index, {})
        for name, place, around in variable_records(data, start, min(start + size, len(data))):
            if place in places:
                scope = unit.symbols[places[around]].name if around in places else ""
                found[unit.symbols[places[place]].name, name, scope] = None
    return tuple(found)


def function_files(unit: ObjectUnit) -> dict[str, str]:
    """The source file of each function that has lines in the debug data (/Z7), in lower case."""
    return {name: file for name, (file, _, _) in function_lines(unit).items()}


def function_lines(unit: ObjectUnit) -> dict[str, tuple[str, int, int]]:
    """(source file, first line, last line) of each function that has lines in the debug data. Those
    of other files, which code that was expanded into it has, do not count."""
    found = {}
    for name, rows in function_rows(unit).items():
        # The first row is not always the first line: code moves when it is made faster.
        lines = [row.line for row in rows if row.file == rows[0].file]
        found[name] = rows[0].file, min(lines), max(lines)
    return found


class LineRow(NamedTuple):
    """Code from `start` on, up to `end` or to the end of the function, counted from its entry."""

    file: str
    line: int
    start: int
    end: int | None


def function_rows(unit: ObjectUnit) -> dict[str, list[LineRow]]:
    """Which code of each function is of which line."""
    strings, checksums, found = b"", b"", {}
    for index, data, kind, start, size in _parts(unit):
        places = unit.debug_places.get(index, {})
        if kind == _STRINGS:
            strings = data[start : start + size]
        elif kind == _CHECKSUMS:
            checksums = data[start : start + size]
        elif kind == _LINES and size >= 24 and start in places:
            found[unit.symbols[places[start]].name] = list(_rows(data, start + 12, min(start + size, len(data))))
    files, result = _files(strings, checksums), {}
    for name, rows in found.items():
        starts = sorted({at for _, _, at in rows})
        ends = dict(zip(starts, starts[1:]))
        if known := [LineRow(files[file], line, at, ends.get(at)) for file, line, at in rows if file in files]:
            result[name] = known
    return result


def _rows(data: bytes, at: int, end: int) -> Iterator[tuple[int, int, int]]:
    """(file, line, offset). Each block has a file, how many lines and how many bytes, and then an
    offset and a line for each."""
    while at + 12 <= end:
        file, count, size = struct.unpack_from("<III", data, at)
        for row in range(at + 12, min(at + 12 + 8 * count, end - 7), 8):
            offset, line = struct.unpack_from("<II", data, row)
            yield file, line & 0xFFFFFF, offset
        at += max(size, 12)


def _files(strings: bytes, checksums: bytes) -> dict[int, str]:
    files, at = {}, 0
    while at + 6 <= len(checksums):
        offset, length = struct.unpack_from("<IB", checksums, at)
        end = strings.find(b"\0", offset)
        files[at] = strings[offset:end].decode("latin-1").replace("/", "\\").casefold()
        at += 6 + length + 3 & ~3
    return files
