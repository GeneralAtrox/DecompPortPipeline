"""STABS (ELF `.stab` and Mach-O symbol tables) and MIPS MDEBUG (ECOFF) symbol information."""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import Iterable, Iterator

from formats.base import c_string, take
from symbols.readers.debug_model import (
    Collector, DebugField, DebugFormatError, DebugLocal, DebugSymbol, DebugType,
)  # fmt: skip

_GSYM, _FUN, _STSYM, _LCSYM, _RSYM, _SLINE = 0x20, 0x24, 0x26, 0x28, 0x40, 0x44
_SO, _LSYM, _SOL, _PSYM, _UNDF = 0x64, 0x80, 0x84, 0xA0, 0x00
_MDEBUG_MAGIC, _STABS_MARK = 0x7009, 0x8F300
_ST_GLOBAL, _ST_STATIC, _ST_PARAM, _ST_LOCAL, _ST_PROC, _ST_BLOCK = 1, 2, 3, 4, 6, 7
_ST_END, _ST_MEMBER, _ST_STATIC_PROC = 8, 9, 14
_SC_DATA, _SC_REGISTER, _SC_INFO = 2, 4, 11
_FIELD = re.compile(r"([A-Za-z_$~][\w$.]*):([^:]*?),(\d+),(\d+);")
_AGGREGATE = re.compile(r"^[Tt]t?\(?[\d,]+\)?=([sue])(.*)$", re.S)


@dataclass(frozen=True, slots=True)
class Stab:
    kind: int
    desc: int
    value: int
    text: str


@dataclass
class _Function:
    name: str
    va: int
    unit: str
    source: str
    line: int
    size: int = 0
    locals: list[DebugLocal] = field(default_factory=list)


def _split(text: str) -> tuple[str, str]:
    """`name:descriptor`; a `::` belongs to a C++ name."""
    match = re.search(r"(?<!:):(?!:)", text)
    return (text[: match.start()], text[match.end() :]) if match else (text, "")


_TYPE_NUMBER = re.compile(r"\(\d+,\d+\)|\d+")
_DECLARES = re.compile(r"[Tt]t?(\(\d+,\d+\)|\d+)")


class _Names:
    """What each type number of the current compile unit is called."""

    def __init__(self) -> None:
        self.known: dict[str, str] = {}

    def declare(self, name: str, descriptor: str) -> None:
        match = _DECLARES.match(descriptor)
        if match and name.strip():
            self.known.setdefault(match[1], name)

    def of(self, text: str) -> str:
        """The name of a type reference, or the reference itself where it has none."""
        match = _TYPE_NUMBER.match(text)
        if not match:
            return text
        number, rest = match[0], text[match.end() :]
        if number in self.known:
            return self.known[number]
        if rest[:2] in ("=*", "=&"):
            return f"{self.of(rest[2:])} {rest[1]}"
        return number


def _type_entry(name: str, descriptor: str, names: _Names) -> DebugType | None:
    match = _AGGREGATE.match(descriptor)
    if not match or not name.strip():
        return None
    letter, body = match[1], match[2]
    if letter == "e":
        values = re.findall(r"([A-Za-z_$][\w$]*):(-?\d+),", body)
        return DebugType(name, "enum", 4, (), tuple((n, int(v)) for n, v in values))
    size = re.match(r"\d+", body)
    fields = tuple(
        DebugField(member, names.of(type_text), int(bits) // 8, int(width) // 8)
        for member, type_text, bits, width in _FIELD.findall(body[size.end() :] if size else body)
    )
    kind = "struct" if letter == "s" else "union"
    return DebugType(name, kind, int(size[0]) if size else 0, fields)


def read_stabs(stabs: Iterable[Stab], found: Collector) -> None:
    """Functions, parameters, locals and aggregate types of a stab stream."""
    current: _Function | None = None
    unit = source = directory = pending = ""
    names = _Names()

    def close() -> None:
        nonlocal current
        if current:
            found.symbol(
                DebugSymbol(current.name, current.va, current.size, "func", ".text", current.unit,
                            tuple(current.locals), current.source, current.line)  # fmt: skip
            )
            current = None

    for stab in stabs:
        text = stab.text
        if text.endswith("\\"):  # a long descriptor continues in the next stab
            pending += text[:-1]
            continue
        text, pending = pending + text, ""
        if stab.kind == _SO:
            close()
            if text.endswith("/"):
                directory = text
            elif text:
                names = _Names()
                unit = source = text if text.startswith("/") else directory + text
                found.unit(unit)
            continue
        if stab.kind == _SOL:
            source = text
            continue
        if stab.kind == _FUN and not text:  # GCC marks the end: the value is the length
            if current:
                current.size = stab.value
            close()
            continue
        name, descriptor = _split(text)
        if stab.kind == _FUN and descriptor[:1] in ("F", "f"):
            close()
            current = _Function(name, stab.value, unit, source, stab.desc)
        elif stab.kind == _SLINE and current and not current.line:
            current.line = stab.desc
        elif stab.kind in (_GSYM, _STSYM, _LCSYM) and name:
            found.symbol(DebugSymbol(name, stab.value, 0, "data", ".data", unit))
        elif stab.kind in (_LSYM, _PSYM, _RSYM) and name:
            names.declare(name, descriptor)
            record = _type_entry(name, descriptor, names)
            if record:
                found.type(record)
            elif current and descriptor[:1] not in ("t", "T"):
                offset = stab.value - (1 << 32) if stab.value >= 1 << 31 else stab.value
                storage = {_PSYM: "param", _RSYM: "reg"}.get(stab.kind, "stack")
                type_text = names.of(descriptor.lstrip("pPrv"))
                current.locals.append(DebugLocal(name, type_text, offset, 0, storage))
    close()


def elf_stabs(section: bytes, strings: bytes, little: bool) -> Iterator[Stab]:
    """`.stab` with `.stabstr`; each object's strings follow those of the one before."""
    if len(section) % 12:
        raise DebugFormatError(".stab is not a whole number of entries")
    layout = struct.Struct(("<" if little else ">") + "IBBHI")
    base = following = 0
    for offset, kind, _, desc, value in layout.iter_unpack(section):
        if kind == _UNDF:  # the header of one object: value is the size of its strings
            base, following = following, following + value
            continue
        yield Stab(kind, desc, value, c_string(strings, base + offset, "stab") if offset else "")


def macho_stabs(data: bytes) -> Iterator[Stab]:
    """The debugging entries (`N_STAB`) of a Mach-O symbol table; of a fat file, the first."""
    if data[:4] == b"\xca\xfe\xba\xbe":
        (offset, size) = struct.unpack_from(">II", data, 16)
        data = take(data, offset, size, "Mach-O slice")
    magic = data[:4]
    order = "<" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
    wide = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    if not wide and magic not in (b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce"):
        raise DebugFormatError("not a Mach-O file")
    (commands,) = struct.unpack_from(f"{order}I", data, 16)
    at = 32 if wide else 28
    for _ in range(commands):
        command, size = struct.unpack_from(f"{order}II", data, at)
        if size < 8:
            raise DebugFormatError("Mach-O load command of impossible size")
        if command == 2:  # LC_SYMTAB
            symoff, count, stroff, strsize = struct.unpack_from(f"{order}4I", data, at + 8)
            strings = take(data, stroff, strsize, "Mach-O string table")
            layout = struct.Struct(order + ("IBBHQ" if wide else "IBBHI"))
            table = take(data, symoff, count * layout.size, "Mach-O symbol table")
            for offset, kind, _, desc, value in layout.iter_unpack(table):
                if kind & 0xE0:
                    text = c_string(strings, offset, "stab") if offset else ""
                    yield Stab(kind, desc, value, text)
            return
        at += size


class _Mdebug:
    """The symbolic header and tables; its offsets count from the start of the file."""

    def __init__(self, data: bytes, offset: int, little: bool) -> None:
        self.data, self.little = data, little
        order = self.order = "<" if little else ">"
        header = struct.unpack(f"{order}hh23i", take(data, offset, 96, "MDEBUG header"))
        if header[0] != _MDEBUG_MAGIC:
            raise DebugFormatError(f"MDEBUG magic is {header[0] & 0xFFFF:#x}, not 0x7009")
        (self.proc_count, self.proc_at, self.symbol_count, self.symbol_at) = header[7:11]
        (self.local_size, self.local_at, self.external_size, self.external_at) = header[15:19]
        (self.file_count, self.file_at) = header[19:21]
        (self.extern_count, self.extern_at) = header[23:25]
        if min(header[2:]) < 0:
            raise DebugFormatError("MDEBUG header has a negative count or offset")

    def string(self, table: int, size: int, offset: int) -> str:
        if not 0 <= offset < size:
            return ""
        return c_string(take(self.data, table, size, "MDEBUG strings"), offset, "MDEBUG string")

    def symbol(self, at: int) -> tuple[int, int, int, int, int]:
        """(string offset, value, symbol type, storage class, index) of the SYMR at `at`."""
        row = take(self.data, at, 12, "MDEBUG symbol")
        name, value, bits = struct.unpack(f"{self.order}iII", row)
        if self.little:
            return name, value, bits & 0x3F, bits >> 6 & 0x1F, bits >> 12
        return name, value, bits >> 26, bits >> 21 & 0x1F, bits & 0xFFFFF

    def files(self, found: Collector) -> None:
        for number in range(self.file_count):
            row = take(self.data, self.file_at + 72 * number, 72, "MDEBUG file record")
            address, name, strings, size, first, count = struct.unpack_from(f"{self.order}6i", row)
            unit = self.string(self.local_at + strings, size, name)
            found.unit(unit)
            self.file_symbols(found, unit, strings, size, first, count)

    def file_symbols(
        self, found: Collector, unit: str, strings: int, size: int, first: int, count: int
    ) -> None:
        current: _Function | None = None
        block: tuple[str, int, list] | None = None
        if first + count > self.symbol_count or count < 0:
            raise DebugFormatError("MDEBUG file symbols run past the symbol table")
        for index in range(first, first + count):
            name_at, value, kind, storage, aux = self.symbol(self.symbol_at + 12 * index)
            name = self.string(self.local_at + strings, size, name_at)
            if aux & 0xFFF00 == _STABS_MARK:
                found.warn("MDEBUG holds GCC stabs entries, which are not decoded")
                continue
            if kind in (_ST_PROC, _ST_STATIC_PROC):
                current = _Function(name, value, unit, unit, 0)
            elif kind == _ST_END and current and name == current.name:
                found.symbol(
                    DebugSymbol(current.name, current.va, value, "func", ".text", unit,
                                tuple(current.locals), unit)  # fmt: skip
                )
                current = None
            elif kind == _ST_BLOCK and storage == _SC_INFO:
                block = (name, value, [])
            elif kind == _ST_END and block:
                if block[0]:
                    found.type(DebugType(block[0], "struct", block[1], tuple(block[2])))
                block = None
            elif kind == _ST_MEMBER and block:
                block[2].append(DebugField(name, "", value // 8, 0))
            elif kind in (_ST_PARAM, _ST_LOCAL) and current and name:
                offset = value - (1 << 32) if value >= 1 << 31 else value
                place = "reg" if storage == _SC_REGISTER else "stack"
                if kind == _ST_PARAM and place != "reg":
                    place = "param"
                current.locals.append(DebugLocal(name, "", offset, 0, place))
            elif kind == _ST_STATIC and storage == _SC_DATA and name:
                found.symbol(DebugSymbol(name, value, 0, "data", ".data", unit))

    def externals(self, found: Collector) -> None:
        known = {s.va for s in found.symbols.values()}
        for number in range(self.extern_count):
            name_at, value, kind, storage, _ = self.symbol(self.extern_at + 16 * number + 4)
            name = self.string(self.external_at, self.external_size, name_at)
            if not name or value in known:
                continue
            if kind in (_ST_PROC, _ST_STATIC_PROC):
                found.symbol(DebugSymbol(name, value, 0, "func", ".text"))
            elif kind == _ST_GLOBAL and storage not in (0, 6):
                found.symbol(DebugSymbol(name, value, 0, "data", ".data"))


def read_mdebug(data: bytes, offset: int, little: bool, found: Collector) -> None:
    """`data` is the whole file; `offset` is where the `.mdebug` section starts."""
    tables = _Mdebug(data, offset, little)
    tables.files(found)
    tables.externals(found)
