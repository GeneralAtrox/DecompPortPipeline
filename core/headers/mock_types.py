"""The type records and the virtual tables that the mock compiler writes into its objects, as far
as the header checks read them: classes with bases, fields, bit fields and virtual functions."""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

from core.headers.index import HeaderTree
from core.headers.members import Member
from core.headers.parse import Decl, split_commas

_PRIMITIVES = {
    "void": 0x03, "bool": 0x30, "char": 0x70, "unsigned char": 0x20, "signed char": 0x10,
    "short": 0x11, "unsigned short": 0x21, "wchar_t": 0x71, "int": 0x74, "unsigned int": 0x75,
    "unsigned": 0x75, "long": 0x12, "unsigned long": 0x22, "float": 0x40, "double": 0x41,
    "__int64": 0x76, "enum": 0x74,
}  # fmt: skip
_ACCESS = {"private": 1, "protected": 2, "public": 3}
_ACCESS_LETTER = {"private": "E", "protected": "M", "public": "U"}
_THISCALL = 11
PURE = "__purecall"


@dataclass(frozen=True)
class Placed:
    """A field with its place. `width` is that of a bit field, whose first bit is `bit`."""

    name: str
    access: str
    offset: int
    size: int
    text: str  # its type
    bit: int = 0
    width: int = 0


@dataclass(frozen=True)
class Laid:
    """How a class is laid out. `fields` are its own, `bases` its bases with their places."""

    size: int
    align: int
    fields: tuple[Placed, ...]
    bases: tuple[tuple[str, int], ...]


# --- virtual tables ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Slot:
    signature: tuple[str, str]
    target: str  # the name of the function in it


def virtual_table(tree: HeaderTree, decl: Decl) -> list[Slot]:
    """As MSVC fills it: the first base's table with the overrides in it, then the new functions.
    Those of one name stand together, the last declared first."""
    bases = tree.bases(decl)
    table = virtual_table(tree, bases[0]) if bases else []
    methods = {tree.signature(m): m for m in tree.members(decl) if m.kind == "method"}
    table = [
        Slot(s.signature, _target(decl, methods[s.signature])) if s.signature in methods else s
        for s in table
    ]
    if any(slot.signature[0] == "~" for slot in table):  # every class has a destructor
        table = [Slot(s.signature, f"??_G{decl.name}@@") if s.signature[0] == "~" else s for s in table]
    for group in tree.virtuals(decl).groups.values():
        table += [Slot(tree.signature(m), _target(decl, m)) for m in reversed(group)]
    return table


def _target(decl: Decl, member: Member) -> str:
    if re.search(r"=\s*0\s*$", member.text):
        return PURE
    name, params = member.signature
    if name == "~":
        return f"??_G{decl.name}@@"
    return f"?{name}@{decl.name}@@{_ACCESS_LETTER[member.access]}AE{params}Z"


# --- type records -----------------------------------------------------------------------------


@dataclass
class TypeWriter:
    """Collects the records. `layouts` gives the layout of every class that may be asked for."""

    tree: HeaderTree
    layouts: dict[str, Laid]
    records: list[bytes] = field(default_factory=list)
    known: dict[bytes, int] = field(default_factory=dict)
    written: set[str] = field(default_factory=set)

    def section(self) -> bytes:
        rows = b"".join(struct.pack("<H", len(record)) + record for record in self.records)
        return struct.pack("<I", 1) + rows

    def add(self, leaf: int, body: bytes) -> int:
        record = struct.pack("<H", leaf) + body
        record += bytes(0xF0 | n for n in range(-len(record) % 4, 0, -1))
        if record not in self.known:
            self.known[record] = 0x1000 + len(self.records)
            self.records.append(record)
        return self.known[record]

    def define(self, name: str) -> None:
        """Write the record of a class, and before it those of the classes in it."""
        if name in self.written:
            return
        self.written.add(name)
        laid, decl = self.layouts[name], self.tree.find_type(name.rpartition("::")[2])
        rows = b""
        for base, offset in laid.bases:
            self.define(base)
            rows += _padded(struct.pack("<HHIH", 0x1400, 3, self._class(base), offset))
        for one in laid.fields:
            kind = self._type(one.text, one.size)
            if one.width:
                kind = self.add(0x1205, struct.pack("<IBB", kind, one.width, one.bit))
            head = struct.pack("<HHIH", 0x1405, _ACCESS[one.access], kind, one.offset)
            rows += _padded(head + _name(one.name))
        for member in self.tree.members(decl):
            if member.decl and member.decl.kind == "enum":
                kind = self._enum(f"{name}::{member.decl.name}", member.decl)
                rows += _padded(struct.pack("<HHI", 0x1408, 0, kind) + _name(member.decl.name))
        rows += self._methods(decl)
        members = self.add(0x1203, rows)
        slots = len(virtual_table(self.tree, decl))
        shape = self.add(0x000A, struct.pack("<H", slots) + bytes(slots // 2 + 1)) if slots else 0
        body = struct.pack("<HHIIIH", len(laid.fields), 0, members, 0, shape, laid.size)
        self.add(0x1005, body + _name(name))

    def _enum(self, name: str, decl: Decl) -> int:
        values = self.tree.enum_values(decl)
        rows = b"".join(
            _padded(struct.pack("<HHHi", 0x0403, 3, 0x8003, value or 0) + _name(one))
            for one, value in values.items()
        )
        listed = self.add(0x1203, rows)
        return self.add(0x1007, struct.pack("<HHII", len(values), 0, 0x74, listed) + _name(name))

    def _methods(self, decl: Decl) -> bytes:
        table = [slot.signature for slot in virtual_table(self.tree, decl)]
        new = {id(m) for group in self.tree.virtuals(decl).groups.values() for m in group}
        by_name: dict[str, list[bytes]] = {}
        for member in self.tree.members(decl):
            if member.kind != "method":
                continue
            signature = self.tree.signature(member)
            is_new, is_pure = id(member) in new, member.text.rstrip().endswith("0")
            how = 0
            if signature in table:
                how = (6 if is_pure else 4) if is_new else (5 if is_pure else 1)
            row = struct.pack("<HI", _ACCESS[member.access] | how << 2, self._function(decl, member))
            if is_new:
                row += struct.pack("<I", 4 * table.index(signature))
            by_name.setdefault(member.name, []).append(row)
        rows = b""
        for name, found in by_name.items():
            if len(found) == 1:
                rows += _padded(struct.pack("<H", 0x140B) + found[0] + _name(name))
            else:
                listed = b"".join(row[:2] + bytes(2) + row[2:] for row in found)
                head = struct.pack("<HHI", 0x1407, len(found), self.add(0x1207, listed))
                rows += _padded(head + _name(name))
        return rows

    def _function(self, decl: Decl, member: Member) -> int:
        text = member.text.partition("(")[0].replace("virtual", " ")
        text = re.sub(r"~?\w+\s*$", "", text).strip()
        result = self._type(text or "void", 0)
        params = [self._type(p, 0) for p in split_commas(self.tree.signature(member)[1].strip("()")) if p]
        listed = self.add(0x1201, struct.pack(f"<I{len(params)}I", len(params), *params))
        owner = self._class(decl.name)
        this = self.add(0x1002, struct.pack("<II", owner, 0x0A))
        return self.add(
            0x1009,
            struct.pack("<IIIBBHII", result, owner, this, _THISCALL, 0, len(params), listed, 0),
        )

    def _class(self, name: str) -> int:
        """A mention of a class, as a compiler writes it: the definition is elsewhere."""
        return self.add(0x1005, struct.pack("<HHIIIH", 0, 0x80, 0, 0, 0, 0) + _name(name))

    def _type(self, text: str, size: int) -> int:
        """`size` is that of the whole, which an array's record holds."""
        text = " ".join(re.sub(r"\bconst\b", " ", text).split())
        if text.endswith("]"):
            under = self._type(text.partition("[")[0], 0)
            return self.add(0x1003, struct.pack("<IIH", under, 0x75, size) + _name(""))
        if text.endswith(("*", "&")):
            mode = 0x0A | (0x20 if text[-1] == "&" else 0)
            return self.add(0x1002, struct.pack("<II", self._type(text[:-1], 0), mode))
        text = " ".join(self.tree._plain_type(word) for word in text.split())
        if text in _PRIMITIVES:
            return _PRIMITIVES[text]
        decl = self.tree.find_type(text)
        if decl is not None and decl.kind == "enum":
            return _PRIMITIVES["enum"]
        if text in self.layouts:
            self.define(text)
        return self._class(text)


def _name(text: str) -> bytes:
    return bytes((len(text),)) + text.encode("ascii")


def _padded(row: bytes) -> bytes:
    return row + bytes(0xF0 | n for n in range(-len(row) % 4, 0, -1))
