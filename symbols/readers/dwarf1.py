"""DWARF 1: the `.debug` and `.line` sections that MetroWerks wrote for PS2 and others."""
from __future__ import annotations

import struct
from typing import Iterator

from formats.base import c_string, take
from symbols.readers.debug_model import (
    Collector, DebugField, DebugFormatError, DebugLocal, DebugSymbol, DebugType,
)  # fmt: skip

_SUBROUTINES, _PARAMETER, _LOCAL, _GLOBAL = (0x0006, 0x0014), 0x0005, 0x000C, 0x0007
_UNIT, _MEMBER, _INHERITANCE, _BLOCK = 0x0011, 0x000D, 0x001C, 0x000B
_KINDS = {
    0x0002: "class", 0x0004: "enum", 0x0013: "struct", 0x0017: "union", 0x0016: "typedef",
}  # fmt: skip
# attribute names, without the form in the low four bits
_SIBLING, _LOCATION, _NAME, _FUND, _MOD_FUND, _USER, _MOD_USER = 1, 2, 3, 5, 6, 7, 8
_BYTE_SIZE, _ELEMENTS, _STMT_LIST, _LOW_PC, _HIGH_PC = 0x0B, 0x0F, 0x10, 0x11, 0x12
_MANGLED, _SUBSCRIPTS = 0x200, 0x0A  # the first is MetroWerks' own
_FUNDAMENTAL = {
    0x01: ("char", 1), 0x02: ("signed char", 1), 0x03: ("unsigned char", 1), 0x04: ("short", 2),
    0x05: ("signed short", 2), 0x06: ("unsigned short", 2), 0x07: ("int", 4),
    0x08: ("signed int", 4), 0x09: ("unsigned int", 4), 0x0A: ("long", 4),
    0x0B: ("signed long", 4), 0x0C: ("unsigned long", 4), 0x0D: ("void *", 4),
    0x0E: ("float", 4), 0x0F: ("double", 8), 0x10: ("long double", 8), 0x14: ("void", 0),
    0x15: ("bool", 1), 0x8008: ("long long", 8), 0x8208: ("unsigned long long", 8),
}  # fmt: skip
_MODIFIERS = {1: " *", 2: " &"}


class _Reader:
    def __init__(self, debug: bytes, little: bool) -> None:
        self.data, self.order = debug, "<" if little else ">"
        self.names: dict[int, tuple[str, int]] = {}

    def word(self, data: bytes, at: int, code: str = "I") -> int:
        return struct.unpack_from(self.order + code, data, at)[0]

    def entry(self, at: int) -> tuple[int, int, dict]:
        """(tag, end, attributes) of the entry at `at`; tag 0 is padding."""
        length = self.word(self.data, at)
        if length < 4 or at + length > len(self.data):
            raise DebugFormatError(f"DWARF 1 entry at {at:#x} has length {length:#x}")
        if length < 8:
            return 0, at + length, {}
        tag, here, end, attrs = self.word(self.data, at + 4, "H"), at + 6, at + length, {}
        while here + 2 <= end:
            code = self.word(self.data, here, "H")
            name, form, here = code >> 4, code & 0xF, here + 2
            if form in (1, 2, 6):
                value, here = self.word(self.data, here), here + 4
            elif form in (3, 4):
                width = 2 if form == 3 else 4
                size = self.word(self.data, here, "H" if form == 3 else "I")
                value = take(self.data, here + width, size, "DWARF 1 block")
                here += width + size
            elif form == 5:
                value, here = self.word(self.data, here, "H"), here + 2
            elif form == 7:
                value, here = self.word(self.data, here, "Q"), here + 8
            elif form == 8:
                value = c_string(self.data, here, "DWARF 1 string")
                here = self.data.index(b"\0", here) + 1
            else:
                raise DebugFormatError(f"DWARF 1 attribute form {form} at {here:#x}")
            attrs[name] = value
        return tag, end, attrs

    def entries(self) -> Iterator[tuple[int, int, dict]]:
        at = 0
        while at + 4 <= len(self.data):
            tag, end, attrs = self.entry(at)
            yield at, tag, attrs
            at = end

    def type(self, attrs: dict) -> tuple[str, int]:
        if _FUND in attrs:
            return _FUNDAMENTAL.get(attrs[_FUND], (f"fund_{attrs[_FUND]:#x}", 0))
        if _USER in attrs:
            return self.user(attrs[_USER])
        for key, width in ((_MOD_FUND, 2), (_MOD_USER, 4)):
            if key in attrs:
                block = attrs[key]
                value = self.word(block, len(block) - width, "H" if width == 2 else "I")
                if key == _MOD_FUND:
                    name, size = _FUNDAMENTAL.get(value, (f"fund_{value:#x}", 0))
                else:
                    name, size = self.user(value)
                for modifier in reversed(block[:-width]):
                    if modifier in _MODIFIERS:
                        name, size = name + _MODIFIERS[modifier], 4
                    else:
                        name = {3: "const ", 4: "volatile "}.get(modifier, "") + name
                return name, size
        return "", 0

    def user(self, reference: int) -> tuple[str, int]:
        if reference not in self.names:
            self.names[reference] = (f"type_{reference:x}", 0)  # ends a cycle
            _, _, attrs = self.entry(reference)
            name = attrs.get(_NAME) or f"anon_{reference:x}"
            size = attrs.get(_BYTE_SIZE, 0)
            if _SUBSCRIPTS in attrs:
                name, size = self.array(attrs[_SUBSCRIPTS])
            elif not size and _NAME not in attrs:
                name, size = self.type(attrs)
            self.names[reference] = (name, size)
        return self.names[reference]

    def array(self, block: bytes) -> tuple[str, int]:
        """Subscripts with constant bounds, then the element type as an attribute."""
        at, count, bounds = 0, 1, ""
        while at < len(block):
            form = block[at]
            if form == 8:  # FMT_ET: the element type
                code = self.word(block, at + 1, "H")
                name, value = code >> 4, block[at + 3 :]
                if name in (_FUND, _USER):
                    value = self.word(value, 0, "H" if name == _FUND else "I")
                else:
                    value = take(value, 2, self.word(value, 0, "H"), "array element type")
                element, each = self.type({name: value})
                return element + bounds, each * count
            if form not in (0, 4):
                return "array", 0
            index = 2 if form == 0 else 4
            low = self.word(block, at + 1 + index, "i")
            high = self.word(block, at + 5 + index, "i")
            count *= max(high - low + 1, 0)
            bounds += f"[{max(high - low + 1, 0)}]"
            at += 9 + index
        return "array", 0

    def place(self, block: bytes) -> tuple[str, int]:
        """(storage, offset, register or address) of a location description."""
        if not block:
            return "unknown", 0
        first = block[0]
        if first == 1:
            return "reg", self.word(block, 1)
        if first == 3:
            return "static", self.word(block, 1)
        if first == 2:  # base register, then a constant and an add
            if len(block) >= 11 and block[5] == 4:
                return "stack", self.word(block, 6, "i")
            return "stack", 0
        if first == 4:
            return "offset", self.word(block, 1)
        return "unknown", 0


def _lines(line: bytes, order: str, offset: int) -> dict[int, int]:
    """Address to line number for the compile unit whose table starts at `offset`."""
    length, base = struct.unpack_from(order + "II", line, offset)
    found: dict[int, int] = {}
    for at in range(offset + 8, min(offset + length, len(line)) - 9, 10):
        number, _, delta = struct.unpack_from(order + "IHI", line, at)
        found.setdefault(base + delta, number)
    return found


class _Walk:
    def __init__(self, reader: _Reader, line: bytes, found: Collector) -> None:
        self.reader, self.line, self.found = reader, line, found
        self.unit, self.lines = "", {}
        self.function: tuple[dict, list[DebugLocal], int] | None = None
        self.type: tuple[dict, str, list, list, int] | None = None

    def close(self) -> None:
        if self.function:
            attrs, locals_info, _ = self.function
            low, high = attrs[_LOW_PC], attrs.get(_HIGH_PC, attrs[_LOW_PC])
            name = attrs.get(_MANGLED) or attrs.get(_NAME, "")
            self.found.symbol(
                DebugSymbol(name, low, max(high - low, 0), "func", ".text", self.unit,
                            tuple(locals_info), self.unit, self.lines.get(low, 0))  # fmt: skip
            )
            self.function = None

    def close_type(self) -> None:
        if self.type:
            attrs, kind, fields, bases, _ = self.type
            self.found.type(
                DebugType(attrs.get(_NAME, ""), kind, attrs.get(_BYTE_SIZE, 0), tuple(fields),
                          (), tuple(bases))  # fmt: skip
            )
            self.type = None

    def variable(self, tag: int, attrs: dict) -> None:
        storage, value = self.reader.place(attrs.get(_LOCATION, b""))
        type_name, size = self.reader.type(attrs)
        name = attrs.get(_NAME, "")
        if tag == _GLOBAL or storage == "static":
            if name and storage == "static":
                self.found.symbol(DebugSymbol(name, value, size, "data", ".data", self.unit))
        elif self.function and name:
            if tag == _PARAMETER and storage != "reg":
                storage = "param"
            self.function[1].append(DebugLocal(name, type_name, value, size, storage))

    def enums(self, attrs: dict) -> None:
        block, at, values = attrs.get(_ELEMENTS, b""), 0, []
        while at + 5 <= len(block):
            value = self.reader.word(block, at, "i")
            name = c_string(block, at + 4, "enumerator")
            at = block.index(b"\0", at + 4) + 1
            values.append((name, value))
        self.found.type(
            DebugType(attrs[_NAME], "enum", attrs.get(_BYTE_SIZE, 4), (), tuple(values))
        )

    def run(self) -> None:
        for at, tag, attrs in self.reader.entries():
            if self.type and at >= self.type[4]:
                self.close_type()
            if self.function and at >= self.function[2]:
                self.close()
            if tag == _UNIT:
                self.unit = attrs.get(_NAME, "")
                self.found.unit(self.unit)
                self.lines = {}
                if _STMT_LIST in attrs and attrs[_STMT_LIST] + 8 <= len(self.line):
                    self.lines = _lines(self.line, self.reader.order, attrs[_STMT_LIST])
            elif tag in _SUBROUTINES and _LOW_PC in attrs:
                self.close()
                self.function = (attrs, [], attrs.get(_SIBLING, len(self.reader.data)))
            elif tag in (_PARAMETER, _LOCAL, _GLOBAL):
                self.variable(tag, attrs)
            elif tag in (_MEMBER, _INHERITANCE) and self.type:
                _, offset = self.reader.place(attrs.get(_LOCATION, b""))
                type_name, size = self.reader.type(attrs)
                if tag == _INHERITANCE:
                    self.type[3].append(DebugField(type_name, type_name, offset, size))
                else:
                    name = attrs.get(_NAME, "")
                    self.type[2].append(DebugField(name, type_name, offset, size))
            elif tag == 0x0004 and _NAME in attrs:
                self.enums(attrs)
            elif tag in _KINDS and tag != 0x0004 and _NAME in attrs:
                self.close_type()
                if tag == 0x0016:
                    name, size = self.reader.type(attrs)
                    alias = (DebugField("", name, 0, size),)
                    self.found.type(DebugType(attrs[_NAME], "typedef", size, alias))
                elif _BYTE_SIZE in attrs:
                    end = attrs.get(_SIBLING, len(self.reader.data))
                    self.type = (attrs, _KINDS[tag], [], [], end)
        self.close_type()
        self.close()


def read_dwarf1(debug: bytes, line: bytes, little: bool, found: Collector) -> None:
    _Walk(_Reader(debug, little), line, found).run()
