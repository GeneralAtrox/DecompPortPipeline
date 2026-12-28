"""CodeView type records of a PDB's TPI stream, in all three generations.

`16t` records (VC 4) hold 16-bit type indices, `ST` records (VC 5 and 6) 32-bit indices and
length-prefixed names, and the current ones (VC 7 on) 32-bit indices and zero-ended names.
"""
from __future__ import annotations

import struct
from collections.abc import Iterator

from formats.base import c_string, take
from symbols.readers.debug_model import DebugField, DebugFormatError, DebugType

_HEADER_16T = (19950410, 19951122)  # TPI versions with the short header
# leaf: (family, layout); layouts are "16t", "st" and "sz"
_AGGREGATES = {
    0x0004: ("class", "16t"), 0x0005: ("struct", "16t"), 0x0006: ("union", "16t"),
    0x0007: ("enum", "16t"), 0x1004: ("class", "st"), 0x1005: ("struct", "st"),
    0x1006: ("union", "st"), 0x1007: ("enum", "st"), 0x1504: ("class", "sz"),
    0x1505: ("struct", "sz"), 0x1506: ("union", "sz"), 0x1507: ("enum", "sz"),
    0x1519: ("class", "sz"),
}  # fmt: skip
_POINTERS = {0x0002, 0x1002}
_MODIFIERS = {0x0001, 0x1001}
_ARRAYS = {0x0003: "16t", 0x1003: "st", 0x1503: "sz"}
_BITFIELDS = {0x0206, 0x1205}
_FIELD_LISTS = {0x0204, 0x1203}
# primitive kind: (name, size)
_PRIMITIVES = {
    0x00: ("...", 0), 0x03: ("void", 0), 0x08: ("HRESULT", 4), 0x10: ("signed char", 1),
    0x11: ("short", 2), 0x12: ("long", 4), 0x13: ("__int64", 8), 0x20: ("unsigned char", 1),
    0x21: ("unsigned short", 2), 0x22: ("unsigned long", 4), 0x23: ("unsigned __int64", 8),
    0x30: ("bool", 1), 0x40: ("float", 4), 0x41: ("double", 8), 0x42: ("long double", 10),
    0x68: ("__int8", 1), 0x69: ("unsigned __int8", 1), 0x70: ("char", 1), 0x71: ("wchar_t", 2),
    0x72: ("__int16", 2), 0x73: ("unsigned __int16", 2), 0x74: ("int", 4),
    0x75: ("unsigned int", 4), 0x76: ("__int64", 8), 0x77: ("unsigned __int64", 8),
    0x7A: ("char16_t", 2), 0x7B: ("char32_t", 4), 0x7C: ("char8_t", 1),
}  # fmt: skip
_NUMERIC = {
    0x8000: "<b", 0x8001: "<h", 0x8002: "<H", 0x8003: "<i", 0x8004: "<I", 0x8009: "<q",
    0x800A: "<Q",
}  # fmt: skip
# What a pointer to a member takes in 32 bits, {how it says it is: bytes}, and by the bases of its class if it does not
# say, as MSVC 5 and 6 never do: with one at most, with several and with a `virtual` one.
_TO_MEMBERS = {1: 4, 2: 4, 3: 8, 4: 12, 5: 4, 6: 8, 7: 12, 8: 16}
_TO_DATA, _TO_FUNCTIONS = (4, 4, 8), (4, 8, 12)
_MAX_DEPTH = 24
_FORWARD = 0x80


def numeric(data: bytes, at: int) -> tuple[int, int]:
    """A CodeView numeric leaf: the value and the position after it."""
    (value,) = struct.unpack_from("<H", data, at)
    if value < 0x8000:
        return value, at + 2
    if value not in _NUMERIC:
        raise DebugFormatError(f"unknown numeric leaf {value:#x}")
    layout = _NUMERIC[value]
    (value,) = struct.unpack_from(layout, data, at + 2)
    return value, at + 2 + struct.calcsize(layout)


def name_at(data: bytes, at: int, prefixed: bool) -> tuple[str, int]:
    """A length-prefixed or zero-ended name and the position after it."""
    if not prefixed:
        text = c_string(data, at, "CodeView name")
        return text, data.index(b"\0", at) + 1
    length = take(data, at, 1, "name length")[0]
    raw = take(data, at + 1, length, "CodeView name")
    return raw.decode("utf-8", "surrogateescape"), at + 1 + length


def records_in(data: bytes, at: int) -> Iterator[tuple[int, int, bytes]]:
    """(where it starts, kind, what is in it) of each record from a place on. One that is not whole is an error, as
    nobody knows what the ones behind it are."""
    while at + 4 <= len(data):
        length, kind = struct.unpack_from("<HH", data, at)
        if length < 2:
            raise DebugFormatError(f"the record at {at:#x} has no kind")
        yield at, kind, take(data, at + 4, length - 2, "a record")
        at += 2 + length
    if any(data[at:]):
        raise DebugFormatError(f"the record at {at:#x} is cut short")


class TypeTable:
    def __init__(self, stream: bytes) -> None:
        self.records: dict[int, tuple[int, bytes]] = {}
        self.unsupported: set[int] = set()
        self._definitions: dict[str, int] | None = None
        if not stream:
            return
        (version,) = struct.unpack_from("<I", stream)
        if version in _HEADER_16T:
            first, last = struct.unpack_from("<HH", stream, 4)
            at = 16
        else:
            _, at, first, last = struct.unpack_from("<4I", stream)
        if last < first or last - first > len(stream) // 4:
            raise DebugFormatError(f"TPI type index range {first:#x}-{last:#x} is not possible")
        for index in range(first, last):
            (length,) = struct.unpack_from("<H", stream, at)
            body = take(stream, at + 2, length, "type record")
            if length < 2:
                raise DebugFormatError(f"type record {index:#x} is too short")
            self.records[index] = (struct.unpack_from("<H", body)[0], body[2:])
            at += 2 + length

    def aggregate(self, index: int) -> tuple[str, str, int, int, int, int, str] | None:
        """(kind, name, size, property, field list, underlying type, layout) of a record."""
        leaf, body = self.records.get(index, (0, b""))
        if leaf not in _AGGREGATES:
            return None
        kind, layout = _AGGREGATES[leaf]
        short, size, under = layout == "16t", 0, 0
        if kind == "enum":
            if short:
                _, under, fields, prop = struct.unpack_from("<4H", body)
                at = 8
            else:
                _, prop, under, fields = struct.unpack_from("<HHII", body)
                at = 12
        else:
            if short:
                _, fields, prop = struct.unpack_from("<3H", body)
                at = 6 if kind == "union" else 10
            else:
                _, prop, fields = struct.unpack_from("<HHI", body)
                at = 8 if kind == "union" else 16
            size, at = numeric(body, at)
        name, _ = name_at(body, at, layout != "sz")
        return kind, name, size, prop, fields, under, layout

    def resolve(self, index: int) -> int:
        """The definition behind a forward reference."""
        found = self.aggregate(index)
        if not found or not found[3] & _FORWARD:
            return index
        if self._definitions is None:
            self._definitions = {}
            for other in self.records:
                record = self.aggregate(other)
                if record and not record[3] & _FORWARD:
                    self._definitions.setdefault(record[1], other)
        return self._definitions.get(found[1], index)

    def describe(self, index: int, depth: int = 0) -> tuple[str, int]:
        """The C name and size of a type index."""
        if index < 0x1000:
            name, size = _PRIMITIVES.get(index & 0xFF, (f"T_{index & 0xFF:#x}", 0))
            mode = index >> 8 & 0xF
            if mode:
                return f"{name} *", 8 if mode == 6 else 4
            return name, size
        if depth > _MAX_DEPTH or index not in self.records:
            return f"type_{index:#x}", 0
        leaf, body = self.records[index]
        if leaf in _AGGREGATES:
            kind, name, size, *_, under, _layout = self.aggregate(self.resolve(index))
            return name, self.describe(under, depth + 1)[1] if kind == "enum" else size
        if leaf in _POINTERS:
            if leaf == 0x0002:
                attributes, under = struct.unpack_from("<HH", body)
            else:
                under, attributes = struct.unpack_from("<II", body)
            size = 8 if attributes & 0x1F == 0x0C else 4
            if leaf == 0x1002 and attributes >> 5 & 7 in (2, 3):
                size = self._to_member(attributes, body, size)
            return f"{self.describe(under, depth + 1)[0]} *", size
        if leaf in _MODIFIERS:
            if leaf == 0x0001:
                flags, under = struct.unpack_from("<HH", body)
            else:
                under, flags = struct.unpack_from("<IH", body)
            name, size = self.describe(under, depth + 1)
            return ("const " if flags & 1 else "volatile " if flags & 2 else "") + name, size
        if leaf in _ARRAYS:
            short = _ARRAYS[leaf] == "16t"
            (under,) = struct.unpack_from("<H" if short else "<I", body)
            size, _ = numeric(body, 4 if short else 8)
            name, each = self.describe(under, depth + 1)
            return f"{name}[{size // each if each else ''}]", size
        if leaf in _BITFIELDS:
            if leaf == 0x0206:
                length, _, under = struct.unpack_from("<BBH", body)
            else:
                under, length, _ = struct.unpack_from("<IBB", body)
            name, size = self.describe(under, depth + 1)
            return f"{name} : {length}", size
        return f"type_{index:#x}", 0

    def _to_member(self, attributes: int, body: bytes, word: int) -> int:
        """How long a pointer to a member is, or 0 if nothing tells."""
        if told := attributes >> 13 & 0x3F:
            return told
        owner, kind = struct.unpack_from("<IH", body, 8)
        if word == 4 and kind in _TO_MEMBERS:
            return _TO_MEMBERS[kind]
        return self.member_pointer(owner, is_function=attributes >> 5 & 7 == 3) if word == 4 and not kind else 0

    def member_pointer(self, owner: int, *, is_function: bool) -> int:
        """How long a pointer to a member of a class is in 32 bits as its bases make it, or 0 if they are not known.
        A `#pragma pointers_to_members` or `/vmg` that makes them all longer is in no record."""
        found = self._inheritance(owner)
        return 0 if found is None else (_TO_FUNCTIONS if is_function else _TO_DATA)[found]

    def _inheritance(self, index: int, depth: int = 0) -> int | None:
        """Whether a class has one base at most (0), several or one that is not at its start (1), or a `virtual` one (2),
        itself or by a base."""
        record = self.aggregate(self.resolve(index))
        if record is None or record[0] == "enum" or record[3] & _FORWARD or depth > _MAX_DEPTH:
            return None
        bases = [one for one in self.members(record[4], record[6], set()) if one[0] == "base"]
        below = [self._inheritance(under, depth + 1) for _, _, under, _ in bases]
        if None in below:
            return None
        if 2 in below or any(offset < 0 for *_, offset in bases):
            return 2
        return int(len(bases) > 1 or 1 in below or any(offset for *_, offset in bases))

    def members(self, index: int, layout: str, seen: set[int]):
        """Yield ("field" | "base" | "enum", name, type index, value) from a field list."""
        leaf, body = self.records.get(index, (0, b""))
        if leaf not in _FIELD_LISTS or index in seen:
            return
        seen.add(index)
        short, prefixed = layout == "16t", layout != "sz"
        ti, at = ("<H", 0) if short else ("<I", 0)
        width = struct.calcsize(ti)
        while at + 2 <= len(body):
            if body[at] >= 0xF0:  # padding
                at += max(body[at] & 0x0F, 1)
                continue
            (sub,) = struct.unpack_from("<H", body, at)
            at += 2
            family = sub & 0x00FF if sub >= 0x1500 else None
            if sub in (0x0406, 0x1405, 0x150D):  # member
                if short:
                    under = struct.unpack_from("<H", body, at)[0]
                else:
                    under = struct.unpack_from("<I", body, at + 2)[0]
                offset, at = numeric(body, at + 2 + width)
                name, at = name_at(body, at, prefixed)
                yield "field", name, under, offset
            elif sub in (0x0400, 0x1400):  # base class
                if short:
                    under = struct.unpack_from("<H", body, at)[0]
                else:
                    under = struct.unpack_from("<I", body, at + 2)[0]
                offset, at = numeric(body, at + 2 + width)
                yield "base", "", under, offset
            elif sub in (0x0401, 0x0402, 0x1401, 0x1402):  # virtual base classes
                under = struct.unpack_from(ti, body, at + (0 if short else 2))[0]
                _, at = numeric(body, at + 2 + 2 * width)
                offset, at = numeric(body, at)
                if sub in (0x0401, 0x1401):
                    yield "base", "", under, -1
            elif sub in (0x0403, 0x1502):  # enumerator
                value, at = numeric(body, at + 2)
                name, at = name_at(body, at, prefixed)
                yield "enum", name, 0, value
            elif sub in (0x0405, 0x1404):  # continued in another list
                under = struct.unpack_from(ti, body, at + (0 if short else 2))[0]
                at += width + (0 if short else 2)
                yield from self.members(under, layout, seen)
            elif sub in (0x040C, 0x140B, 0x1511):  # one method
                (attributes,) = struct.unpack_from("<H", body, at)
                at += 2 + width + (4 if attributes >> 2 & 7 in (4, 6) else 0)
                _, at = name_at(body, at, prefixed)
            elif sub in (0x0407, 0x0408, 0x0409, 0x0404, 0x1403, 0x1406, 0x1407, 0x1408) or (
                family in (0x0C, 0x0E, 0x0F, 0x10)
            ):  # static member, method, nested type, friend function: two words and a name
                at += width if sub in (0x0404, 0x0409) else width + 2  # 16-bit: only the type
                _, at = name_at(body, at, prefixed)
            elif sub in (0x040A, 0x040B, 0x1409, 0x140A):  # vtable pointer, friend class
                at += width if short else width + 2
            elif sub in (0x040D, 0x140C):  # vtable pointer with offset
                at += width + 4 if short else width + 6
            else:
                self.unsupported.add(sub)
                return  # its length is unknown

    def types(self):
        """Every structure, class, union and enum that has a definition."""
        for index in self.records:
            record = self.aggregate(index)
            if not record or record[3] & _FORWARD:
                continue
            kind, name, size, _, field_list, under, layout = record
            fields, enums, bases = [], [], []
            for what, member, type_index, value in self.members(field_list, layout, set()):
                if what == "enum":
                    enums.append((member, value))
                    continue
                type_name, width = self.describe(type_index)
                if what == "field":
                    fields.append(DebugField(member, type_name, value, width))
                else:
                    bases.append(DebugField(type_name, type_name, value, width))
            if kind == "enum":
                size = self.describe(under)[1]
            yield DebugType(name, kind, size, tuple(fields), tuple(enums), tuple(bases))
