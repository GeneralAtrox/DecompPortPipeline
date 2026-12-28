"""PsyQ PS1 `.sym` files (`MND`): labels, source lines, functions, locals and types."""
from __future__ import annotations

import struct

from formats.base import take
from symbols.readers.debug_model import (
    Collector, DebugExtraction, DebugField, DebugFormatError, DebugLocal, DebugSymbol, DebugType,
    size_by_next,
)  # fmt: skip

MAGIC = b"MND"
# storage classes of a definition
_EXT, _STAT, _REG, _MOS, _ARG, _STRTAG, _MOU, _UNTAG = 2, 3, 4, 8, 9, 10, 11, 12
_TPDEF, _ENTAG, _MOE, _REGPARM, _FIELD, _EOS = 13, 15, 16, 17, 18, 102
_TAGS = {_STRTAG: "struct", _UNTAG: "union", _ENTAG: "enum"}
_BASE = {
    1: "void", 2: "char", 3: "short", 4: "int", 5: "long", 6: "float", 7: "double",
    8: "struct", 9: "union", 10: "enum", 12: "unsigned char", 13: "unsigned short",
    14: "unsigned int", 15: "unsigned long",
}  # fmt: skip


class _Stream:
    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 8

    def take(self, size: int) -> bytes:
        found = take(self.data, self.at, size, "PsyQ record")
        self.at += size
        return found

    def number(self, code: str):
        return struct.unpack("<" + code, self.take(struct.calcsize(code)))[0]

    def text(self) -> str:
        return self.take(self.number("B")).decode("latin-1")


def _type_name(code: int, tag: str, dims: tuple[int, ...]) -> str:
    """A COFF type word: a basic type, then up to six of pointer, function and array."""
    name = tag if tag and not tag.startswith(".") else _BASE.get(code & 0xF, "?")
    arrays, sizes = [], list(dims)
    derived = code >> 4
    while derived:
        kind = derived & 3
        if kind == 1:
            name += " *"
        elif kind == 2:
            name += " ()"
        else:
            arrays.append(f"[{sizes.pop(0) if sizes else ''}]")
        derived >>= 2
    return name + "".join(arrays)


class _Parser:
    def __init__(self) -> None:
        self.found = Collector()
        self.labels: dict[int, str] = {}
        self.functions: dict[int, dict] = {}
        self.open: dict | None = None
        self.tag: tuple[str, str, int, list, list] | None = None
        self.overlay = ""

    def definition(self, value: int, cls: int, code: int, size: int, name: str,
                   tag: str, dims: tuple[int, ...]) -> None:  # fmt: skip
        type_name = _type_name(code, tag, dims)
        signed = value - (1 << 32) if value >= 1 << 31 else value
        if cls in _TAGS:
            self.tag = (name, _TAGS[cls], size, [], [])
        elif cls == _EOS and self.tag:
            title, kind, total, fields, enums = self.tag
            self.found.type(DebugType(title, kind, total, tuple(fields), tuple(enums)))
            self.tag = None
        elif cls in (_MOS, _MOU, _FIELD) and self.tag:
            offset = value // 8 if cls == _FIELD else value
            self.tag[3].append(DebugField(name, type_name, offset, size))
        elif cls == _MOE and self.tag:
            self.tag[4].append((name, signed))
        elif cls == _TPDEF:
            alias = (DebugField("", type_name, 0, size),)
            self.found.type(DebugType(name, "typedef", size, alias))
        elif cls in (_ARG, _REGPARM, _REG) and self.open:
            storage = {_ARG: "param", _REGPARM: "reg", _REG: "reg"}[cls]
            self.open["locals"].append(DebugLocal(name, type_name, signed, size, storage))
        elif cls == 1 and self.open:  # automatic
            self.open["locals"].append(DebugLocal(name, type_name, signed, size, "stack"))
        elif cls in (_EXT, _STAT) and code >> 4 & 3 != 2:
            self.found.symbol(DebugSymbol(name, value, size, "data", self.overlay or ".data"))

    def run(self, data: bytes) -> None:
        stream = _Stream(data)
        while stream.at < len(data):
            value, record = stream.number("I"), stream.number("B")
            if record in (1, 2, 5, 6):
                self.labels.setdefault(value, stream.text())
            elif record in (0x80, 0x8A):
                pass
            elif record in (0x82, 0x84):
                stream.take(1 if record == 0x82 else 2)
            elif record in (0x86, 0x8E, 0x90, 0x92):
                stream.take(4)  # the line number
                if record == 0x8E and self.open:  # function end
                    self.open["size"] = value - self.open["va"]
                    self.open = None
            elif record == 0x88:
                stream.take(4)
                self.found.unit(stream.text())
            elif record in (0x8C, 0x9C):
                stream.take(6 + 6 + 4)  # frame, size, return register, mask and its offset
                if record == 0x9C:
                    stream.take(8)
                line, source, name = stream.number("I"), stream.text(), stream.text()
                self.found.unit(source)
                self.open = {"va": value, "name": name, "source": source, "line": line,
                             "size": 0, "locals": []}  # fmt: skip
                self.functions[value] = self.open
            elif record in (0x94, 0x96):
                cls, code, size = stream.number("H"), stream.number("H"), stream.number("I")
                tag, dims = "", ()
                if record == 0x96:
                    count = stream.number("H")
                    dims = struct.unpack(f"<{count}I", stream.take(4 * count))
                    tag = stream.text()
                self.definition(value, cls, code, size, stream.text(), tag, dims)
            elif record == 0x98:
                stream.take(8)
            elif record == 0x9A:
                self.overlay = f"overlay_{value:x}"
            elif record == 0x9E:
                stream.text(), stream.text()
            else:
                raise DebugFormatError(f"unknown PsyQ record {record:#x} at {stream.at - 1:#x}")

    def symbols(self) -> list[DebugSymbol]:
        result = [
            DebugSymbol(f["name"], va, f["size"], "func", ".text", f["source"],
                        tuple(f["locals"]), f["source"], f["line"])  # fmt: skip
            for va, f in self.functions.items()
        ]
        data = {s.va for s in self.found.symbols.values()}
        result += [
            DebugSymbol(name, va, 0, "unknown", ".text")
            for va, name in self.labels.items()
            if va not in self.functions and va not in data
        ]
        return size_by_next(result, {})


def parse_psyq(data: bytes, source: str = "") -> DebugExtraction:
    if not data.startswith(MAGIC) or len(data) < 8:
        raise DebugFormatError("not a PsyQ symbol file")
    parser = _Parser()
    parser.run(data)
    for symbol in parser.symbols():
        parser.found.symbol(symbol)
    return parser.found.result("psyq_sym", source)
