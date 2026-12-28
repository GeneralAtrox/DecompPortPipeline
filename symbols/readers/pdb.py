"""Program databases: MSF 7.00 (and XDB) and MSVC 6 `pdb2`. Symbol addresses are RVAs."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterator

from formats.base import c_string, take
from symbols.readers.debug_model import (
    Collector, DebugExtraction, DebugFormatError, DebugLocal, DebugSymbol, size_by_next,
)  # fmt: skip
from symbols.readers.pdb_msf import MsfFile
from symbols.readers.pdb_types import TypeTable, name_at

_END = (0x0006, 0x114E, 0x114F)
_REFS_ST = (0x0400, 0x0401, 0x0403)  # their name follows the record and is not in its length
_OPENS = (0x0206, 0x0207, 0x0208, 0x1102, 0x1103, 0x1104, 0x114D, 0x115D)  # nested scopes
# record type: has length-prefixed names
_PROCS_32 = {0x100A: True, 0x100B: True, 0x110F: False, 0x1110: False, 0x1146: False,
             0x1147: False}  # fmt: skip
_PROCS_16T = (0x0204, 0x0205)
_PUBLICS = {0x1009: True, 0x110E: False}
_DATA = {0x1007: True, 0x1008: True, 0x110C: False, 0x110D: False}
_BPREL = {0x1006: True, 0x110B: False}
_REGREL = {0x100D: True, 0x1111: False}
_REGISTER = {0x1001: True, 0x1106: False}
_FUNCTION_FLAG = 2
_DBI_V60 = 19970606


@dataclass
class _Proc:
    name: str
    segment: int
    offset: int
    size: int
    unit: str
    locals: list[DebugLocal] = field(default_factory=list)


def _records(data: bytes, start: int = 0) -> Iterator[tuple[int, bytes]]:
    at = start
    while at + 4 <= len(data):
        length, kind = struct.unpack_from("<HH", data, at)
        if length < 2:
            raise DebugFormatError(f"symbol record at {at:#x} has length {length}")
        yield kind, take(data, at + 4, length - 2, "symbol record")
        at += 2 + length
        if kind in _REFS_ST:
            at += take(data, at, 1, "symbol reference name")[0] + 4 & ~3


class _Symbols:
    def __init__(self, types: TypeTable) -> None:
        self.types = types
        self.procs: dict[tuple[int, int], _Proc] = {}
        self.publics: dict[tuple[int, int], tuple[str, bool]] = {}
        self.data: dict[tuple[int, int], tuple[str, int, str]] = {}

    def local(self, name: str, type_index: int, offset: int, storage: str) -> DebugLocal:
        type_name, size = self.types.describe(type_index)
        return DebugLocal(name, type_name, offset, size, storage)

    def read(self, data: bytes, start: int, unit: str) -> None:
        proc, depth = None, 0
        for kind, body in _records(data, start):
            if kind in _PROCS_32 or kind in _PROCS_16T:
                if kind in _PROCS_16T:
                    size, offset, segment = *struct.unpack_from("<I", body, 12), *(
                        struct.unpack_from("<IH", body, 24)
                    )
                    name, _ = name_at(body, 33, True)
                else:
                    (size,) = struct.unpack_from("<I", body, 12)
                    offset, segment = struct.unpack_from("<IH", body, 28)
                    name, _ = name_at(body, 35, _PROCS_32[kind])
                proc, depth = _Proc(name, segment, offset, size, unit), 1
                self.procs.setdefault((segment, offset), proc)
            elif proc and kind in _OPENS:
                depth += 1
            elif proc and kind in _END:
                depth -= 1
                proc = proc if depth else None
            elif kind in _PUBLICS or kind == 0x0203:
                if kind == 0x0203:
                    offset, segment = struct.unpack_from("<IH", body)
                    flags, name = 0, name_at(body, 8, True)[0]
                else:
                    flags, offset, segment = struct.unpack_from("<IIH", body)
                    name = name_at(body, 10, _PUBLICS[kind])[0]
                self.publics[segment, offset] = (name, bool(flags & _FUNCTION_FLAG))
            elif kind in _DATA or kind in (0x0201, 0x0202):
                if kind in _DATA:
                    type_index, offset, segment = struct.unpack_from("<IIH", body)
                    name = name_at(body, 10, _DATA[kind])[0]
                else:
                    offset, segment, type_index = struct.unpack_from("<IHH", body)
                    name = name_at(body, 8, True)[0]
                size = self.types.describe(type_index)[1]
                self.data.setdefault((segment, offset), (name, size, unit))
            elif proc:
                self._local(proc, kind, body)

    def _local(self, proc: _Proc, kind: int, body: bytes) -> None:
        if kind in _BPREL or kind == 0x0200:
            if kind == 0x0200:
                offset, type_index = struct.unpack_from("<iH", body)
                name = name_at(body, 6, True)[0]
            else:
                offset, type_index = struct.unpack_from("<iI", body)
                name = name_at(body, 8, _BPREL[kind])[0]
            proc.locals.append(
                self.local(name, type_index, offset, "param" if offset > 0 else "stack")
            )
        elif kind in _REGREL:
            offset, type_index, _ = struct.unpack_from("<iIH", body)
            name = name_at(body, 10, _REGREL[kind])[0]
            proc.locals.append(self.local(name, type_index, offset, "stack"))
        elif kind in _REGISTER:
            type_index, register = struct.unpack_from("<IH", body)
            name = name_at(body, 6, _REGISTER[kind])[0]
            proc.locals.append(self.local(name, type_index, register, "reg"))


def _old_or_new_dbi(dbi: bytes) -> tuple[int, int, list[int], int, bytes]:
    """(public and symbol stream, module bytes, header size, optional header)."""
    if len(dbi) >= 64 and struct.unpack_from("<i", dbi)[0] == -1:
        version = struct.unpack_from("<I", dbi, 4)[0]
        records = struct.unpack_from("<H", dbi, 20)[0]
        modules, *others = struct.unpack_from("<5i", dbi, 24)
        debug_bytes, ec_bytes = struct.unpack_from("<2i", dbi, 48)
        start = 64 + modules + sum(others) + ec_bytes
        debug = take(dbi, start, debug_bytes, "DBI optional header")
        return records, modules, [64, 64 if version >= _DBI_V60 else 48, *others], version, debug
    records = struct.unpack_from("<H", dbi, 4)[0]
    modules, contributions, section_map, files = struct.unpack_from("<4i", dbi, 8)
    return records, modules, [24, 48, contributions, section_map, files, 0], 0, b""


def _modules(msf: MsfFile, dbi: bytes, start: int, size: int, fixed: int):
    """(object file name, module stream, bytes of symbols) for each module."""
    at, end = start, start + size
    take(dbi, start, size, "DBI module list")
    while at + fixed < end:
        sn_at = at + (34 if fixed == 64 else 26)
        stream, symbol_bytes = struct.unpack_from("<HI", dbi, sn_at)
        name = c_string(dbi, at + fixed, "module name")
        after = at + fixed + len(name.encode("utf-8", "surrogateescape")) + 1
        object_name = c_string(dbi, after, "object name")
        after += len(object_name.encode("utf-8", "surrogateescape")) + 1
        at = start + (after - start + 3 & ~3)
        yield name, stream if stream < len(msf) else None, symbol_bytes


def parse_pdb(data: bytes, source: str = "") -> DebugExtraction:
    msf = MsfFile(data)
    found = Collector()
    if len(msf) < 3:
        raise DebugFormatError("program database has no type stream")
    types = TypeTable(msf.stream(2))
    for record in types.types():
        found.type(record)
    if types.unsupported:
        found.warn("unsupported field leaves: " + ", ".join(map(hex, sorted(types.unsupported))))
    dbi = msf.stream(3) if len(msf) > 3 else b""
    if not dbi:
        found.warn("no DBI stream: types only")
        return found.result(f"pdb_{msf.version}", source)
    records, module_bytes, layout, _, debug = _old_or_new_dbi(dbi)
    symbols = _Symbols(types)
    for name, stream, size in _modules(msf, dbi, layout[0], module_bytes, layout[1]):
        found.unit(name)
        if stream is not None and size:
            symbols.read(msf.stream(stream)[:size], 4, name)
    if records < len(msf):
        symbols.read(msf.stream(records), 0, "")
    sections = _section_headers(msf, debug)
    if not sections:
        found.warn("no section headers: va is the offset in its segment, not an RVA")
    else:
        found.warn("va is an RVA")
    for symbol in _join(symbols, sections):
        found.symbol(symbol)
    return found.result(f"pdb_{msf.version}", source)


def _section_headers(msf: MsfFile, debug: bytes) -> list[tuple[str, int, int]]:
    """(name, RVA, size) by segment number, from the stream that keeps the image's headers."""
    if len(debug) < 12:
        return []
    (stream,) = struct.unpack_from("<H", debug, 10)
    if stream >= len(msf):
        return []
    headers = msf.stream(stream)
    return [
        (headers[at : at + 8].rstrip(b"\0").decode("latin-1"),
         *struct.unpack_from("<I", headers, at + 12), *struct.unpack_from("<I", headers, at + 8))
        for at in range(0, len(headers) - 39, 40)
    ]  # fmt: skip


def _join(symbols: _Symbols, sections: list[tuple[str, int, int]]) -> list[DebugSymbol]:
    """One symbol per address: procedures carry locals, publics carry the decorated name."""
    ends: dict[str, int] = {}

    def place(segment: int, offset: int) -> tuple[str, int]:
        if 0 < segment <= len(sections):
            name, base, size = sections[segment - 1]
            ends[name] = base + size
            return name, base + offset
        return f"{segment:04x}", offset

    result = []
    for key in symbols.procs.keys() | symbols.publics.keys() | symbols.data.keys():
        section, va = place(*key)
        public, is_function = symbols.publics.get(key, ("", False))
        proc, datum = symbols.procs.get(key), symbols.data.get(key)
        if proc:
            result.append(DebugSymbol(public or proc.name, va, proc.size, "func", section,
                                      proc.unit, tuple(proc.locals)))  # fmt: skip
        elif datum:
            result.append(DebugSymbol(public or datum[0], va, datum[1], "data", section, datum[2]))
        else:
            code = is_function or section.startswith(".text")
            kind = "vtable" if public.startswith("??_7") else "rtti" if (
                public.startswith("??_R")) else "func" if code else "data"
            result.append(DebugSymbol(public, va, 0, kind, section))
    return size_by_next(result, ends)
