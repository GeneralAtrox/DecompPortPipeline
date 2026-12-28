"""Read what a compiler says about classes in the type records (`/Z7`) of an object.

Every member is in them, whoever may use it, so no trick with access is needed to see a private
field or the width of a bit field. The object is only read, never run.
"""
from __future__ import annotations

import re
import struct
from collections.abc import Iterator, Sequence
from functools import cached_property

from core.headers.type_facts import SIZE, TABLE, Fact, TypeFacts
from formats.base import FormatError
from formats.object_unit import ObjectUnit
from matching.multi_ver import CompileError
from symbols.readers.debug_model import DebugFormatError
from symbols.readers.pdb_types import TypeTable, name_at, numeric, records_in

_SECTION = ".debug$T"
_ACCESS = ("", "private", "protected", "public")
_VIRTUAL, _INTRODUCES, _PURE = (1, 4, 5, 6), (4, 6), (5, 6)  # kinds of methods
_COMPILER_MADE = 0x100
_UNNAMED = re.compile(r"(?:^|::)(?:__unnamed|<unnamed[^>]*>|<anonymous[^>]*>)$")
_POINTER_MARKS = {0: "*", 1: "&", 2: "::*", 3: "::*", 4: "&&"}
_MAX_DEPTH = 24
_FORWARD = 0x80  # only the name of a class, which another record defines


def record_source(names: Sequence[str]) -> str:
    """One function for each class, so that the object has to describe it."""
    rows = (
        f"struct dp_type_{i} {{ {name}* it; }}; "
        f'extern "C" void dp_show_{i}(dp_type_{i}*) {{}}\n'
        for i, name in enumerate(names)
    )
    return "".join(rows)


def read_facts(unit: ObjectUnit, names: Sequence[str]) -> TypeFacts:
    """The facts about the classes of `record_source`, and about all classes that are parts of
    them or are defined inside them."""
    section = next((s for s in unit.sections if s.name == _SECTION), None)
    if section is None:
        raise CompileError(f"the object holds no type records ({_SECTION})")
    try:
        reader = RecordReader(section.read(0, section.size))
        for index, name in enumerate(names):
            reader.add_root(name, f"dp_type_{index}")
        return TypeFacts(reader.roots, reader.classes)
    except (struct.error, DebugFormatError, FormatError, ValueError) as error:
        raise CompileError(f"type records that can't be read: {error}") from error


class RecordReader:
    def __init__(self, data: bytes) -> None:
        self.table = TypeTable(b"")
        self.roots: dict[str, str] = {}
        self.classes: dict[str, dict[str, Fact]] = {}
        for index, (_, leaf, body) in enumerate(records_in(data, 4), 0x1000):  # behind the signature
            self.table.records[index] = leaf, body
        self._probes = {a[1]: i for i in self.table.records if (a := self.table.aggregate(i))}

    def add_root(self, name: str, probe: str) -> None:
        index = self.table.resolve(self._probes[probe]) if probe in self._probes else None
        pointer = next((row[2] for row in self._walk(index) if row[1] == "it"), 0) if index else 0
        leaf, body = self.table.records.get(pointer, (0, b""))
        if leaf != 0x1002:
            raise CompileError(f"the object does not describe {name}")
        pending = [self.table.resolve(struct.unpack_from("<I", body)[0])]
        self.roots[name] = self._name(pending[0])
        while pending:
            index = self.table.resolve(pending.pop())
            label = self._name(index)
            if label not in self.classes:
                self.classes[label] = {}
                pending += self._describe(index, label)

    def _name(self, index: int) -> str:
        record = self.table.aggregate(index)
        if not record or record[0] == "enum":
            raise CompileError(f"{record[1] if record else hex(index)} is no class")
        return record[1]

    # --- one class ----------------------------------------------------------------------------

    def _describe(self, index: int, label: str) -> list[int]:
        """Fill in the facts of a class; returns the classes in it."""
        facts, inner = self.classes[label], []
        size, fields = self._definition(index, label)
        facts[SIZE] = Fact("size", size)
        if table := self._table_size(index):
            facts[TABLE] = Fact("table", table)
        for what, name, type_index, value, attributes in self._walk(fields):
            access = _ACCESS[attributes & 3]
            if what == "field":
                facts[_free(name, facts)] = self._field(type_index, value, access)
                inner += self._whole(type_index)
            elif what in ("base", "virtual base"):
                parts = self._whole(type_index)
                held = tuple(map(self._name, parts))
                facts[_free(f"{what} {self.spell(type_index)}", facts)] = Fact(
                    "base", value, access, 0, held
                )
                inner += parts
            elif what == "type" and self._is_enum(type_index):
                facts[_free(f"enum {name}", facts)] = Fact("enum", 0, self._values(type_index))
            elif what == "type":
                inner += [i for i in self._whole(type_index) if self._is_defined(i)]
            elif what == "overload" and name != label.rpartition("::")[2] and table:
                result, params = self._signature(type_index)
                facts[name + params] = Fact("overload", value, result)
            elif what == "method" and name.startswith("~"):
                self._add_method("~", type_index, value, attributes, facts)
            elif what == "method" and not name.startswith("__"):
                self._add_method(name, type_index, value, attributes, facts)
        return inner

    def _is_enum(self, index: int) -> bool:
        record = self.table.aggregate(index)
        return bool(record) and record[0] == "enum"

    def _values(self, index: int) -> str:
        """The enumerators of an enum with their values."""
        rows = self._walk(self.table.resolve(index))
        return ", ".join(f"{row[1]} = {row[3]}" for row in rows if row[0] == "enumerator")

    def _definition(self, index: int, label: str) -> tuple[int, int]:
        record = self.table.aggregate(index)
        if not self._is_defined(index):
            raise CompileError(f"the object only knows that there is a {label}")
        return record[2], record[4]

    def _is_defined(self, index: int) -> bool:
        return not self.table.aggregate(self.table.resolve(index))[3] & 0x80

    def _table_size(self, index: int) -> int:
        """How many slots the virtual table has."""
        leaf, body = self.table.records[index]
        if leaf in (0x1006, 0x1506):  # a union
            return 0
        shape, data = self.table.records.get(struct.unpack_from("<I", body, 12)[0], (0, b""))
        return struct.unpack_from("<H", data)[0] if shape == 0x000A else 0

    def _field(self, index: int, offset: int, access: str) -> Fact:
        leaf, body = self.table.records.get(index, (0, b""))
        held = tuple(self._name(i) for i in self._whole(index))
        if leaf == 0x1205:
            under, length, position = struct.unpack_from("<IBB", body)
            return Fact("field", offset, f"{access} {self.spell(under)} : {length}", position)
        size = self.table.describe(index)[1]
        return Fact("field", offset, f"{access} {self.spell(index)} [{size}]", 0, held)

    def _add_method(
        self, name: str, index: int, value: int, attributes: int, facts: dict[str, Fact]
    ) -> None:
        how = attributes >> 2 & 7
        if how not in _VIRTUAL or attributes & _COMPILER_MADE:
            return
        result, params = self._signature(index)
        text = f"{_ACCESS[attributes & 3]} {result}{' = 0' if how in _PURE else ''}"
        kind = "slot" if how in _INTRODUCES else "override"
        facts["~()" if name == "~" else name + params] = Fact(kind, value, text)

    def _whole(self, index: int, depth: int = 0) -> list[int]:
        """The classes that something of this type consists of."""
        leaf, body = self.table.records.get(index, (0, b""))
        if leaf in (0x1001, 0x1003, 0x1503):  # `const`, an array
            return self._whole(struct.unpack_from("<I", body)[0], depth)
        record = self.table.aggregate(index)
        if not record or record[0] == "enum":
            return []
        index = self.table.resolve(index)
        if not _UNNAMED.search(record[1]) or depth > _MAX_DEPTH:
            return [index]
        rows = self._walk(self.table.aggregate(index)[4])
        parts = [self._whole(row[2], depth + 1) for row in rows if row[0] in ("field", "base")]
        return [part for found in parts for part in found]

    def rows_at(self, index: int, at: int, depth: int = 0) -> frozenset[int]:
        """How long the elements are of each array in something of this type that has the byte `at` in its first one. Of
        the members of a union only what all with an array there agree in is known. A type that is not whole, or whose
        size nobody tells, is an error."""
        leaf, body = self.table.records.get(index, (0, b""))
        if depth > _MAX_DEPTH:
            raise ValueError("a type that is nested too deep")
        if at < 0:
            return frozenset()
        if leaf == 0x1001:  # `const`
            return self.rows_at(struct.unpack_from("<I", body)[0], at, depth + 1)
        if leaf in (0x1003, 0x1503):
            under, counted = struct.unpack_from("<II", body)
            whole, end = numeric(body, 8)
            name_at(body, end, leaf == 0x1003)
            size = self.size_of(under)
            if not self.size_of(counted) or not size or whole % size:
                raise ValueError(f"an array of {whole} bytes with elements of {size}")
            return self.rows_at(under, at % size, depth + 1) | ({size} if at < size else set())
        if not (record := self.table.aggregate(index)) or record[0] == "enum":
            return frozenset()
        told = [
            self.rows_at(under, at - value, depth + 1)
            for what, _, under, value, _ in self._walk(self.defined(index))
            if what in ("field", "base") and value <= at < value + self.size_of(under)
        ]  # fmt: skip
        return frozenset.intersection(*found) if (found := [one for one in told if one]) else frozenset()

    def has_pointer(self, index: int, depth: int = 0) -> bool:
        """Whether something of a type is a pointer, or has one in it, but for those that the compiler puts there."""
        leaf, body = self.table.records.get(index, (0, b""))
        if index < 0x1000:
            return bool(index >> 8)
        if depth > _MAX_DEPTH:
            raise ValueError("a type that is nested too deep")
        if leaf in (0x1001, 0x1003, 0x1503, 0x1205):  # `const`, an array, a bit field
            return self.has_pointer(struct.unpack_from("<I", body)[0], depth + 1)
        if not (record := self.table.aggregate(index)):
            return True
        parts = (one for one in self._walk(self.defined(index)) if one[0] in ("field", "base", "virtual base"))
        return record[0] != "enum" and any(self.has_pointer(one[2], depth + 1) for one in parts)

    def defined(self, index: int) -> int:
        """The definition of a class. That there is none, or several that are not the same, is an error."""
        record = self.table.aggregate(index)
        if not record or not record[3] & _FORWARD:
            return index
        return self.named(record[1])[0]

    def named(self, name: str) -> list[int]:
        """All definitions of a class of this name, which have to be the same."""
        found = [index for index, one in self.definitions.items() if one[1] == name]
        if len({(one[0], one[2], self.table.records.get(one[4])) for one in map(self.definitions.get, found)}) != 1:
            raise ValueError(f"{len(found)} definitions of {name}")
        return found

    @cached_property
    def definitions(self) -> dict[int, tuple]:
        """{each class or enum that is defined: what its record says}"""
        every = ((index, self.table.aggregate(index)) for index in self.table.records)
        return {index: one for index, one in every if one and not one[3] & _FORWARD}

    def size_of(self, index: int, depth: int = 0) -> int:
        """The bytes that something of a type takes, which only an array may have none of."""
        leaf, body = self.table.records.get(index, (0, b""))
        if leaf == 0x1001 and depth <= _MAX_DEPTH:
            return self.size_of(struct.unpack_from("<I", body)[0], depth + 1)
        if leaf == 0x1002 and struct.unpack_from("<I", body, 4)[0] >> 5 & 7 in (2, 3):  # to a member
            self.defined(struct.unpack_from("<I", body, 8)[0])
        record = self.table.aggregate(index)
        size = self.table.describe(self.defined(index) if record else index)[1]
        if size <= 0 and leaf not in (0x1003, 0x1503):
            raise ValueError(f"a type without a size: {index:#x}")
        return size

    # --- types as text ------------------------------------------------------------------------

    def spell(self, index: int, depth: int = 0) -> str:
        """A type by its meaning. An unnamed one is told by its members."""
        if index < 0x1000 or index not in self.table.records:
            return self.table.describe(index)[0]
        if depth > _MAX_DEPTH:
            raise ValueError("a type that is nested too deep")
        leaf, body = self.table.records[index]
        again = lambda i: self.spell(i, depth + 1)  # noqa: E731
        if record := self.table.aggregate(index):
            if not _UNNAMED.search(record[1]):
                return record[1]
            rows = self._walk(self.table.aggregate(self.table.resolve(index))[4])
            told = (f"{r[1]}@{r[3]}:{again(r[2]) if r[2] else ''}" for r in rows if r[0] not in ("method", "overload"))
            return f"{record[0]}{{{'; '.join(told)}}}"
        if leaf == 0x1001:
            under, flags = struct.unpack_from("<IH", body)
            words = [word for bit, word in ((1, "const"), (2, "volatile"), (4, "unaligned")) if flags & bit]
            return " ".join([*words, again(under)])
        if leaf == 0x1002:
            under, attributes = struct.unpack_from("<II", body)
            mark = _POINTER_MARKS.get(attributes >> 5 & 7, "*?")
            if mark == "::*":
                owner, kind = struct.unpack_from("<IH", body, 8)
                mark = f" {again(owner)}::*{kind}"
            is_const = " const" if attributes & 0x400 else ""
            return f"{again(under)}{mark}{is_const}{' volatile' if attributes & 0x200 else ''}"
        if leaf in (0x1003, 0x1503):
            (under,) = struct.unpack_from("<I", body)
            return f"{again(under)}[{numeric(body, 8)[0]} bytes]"
        if leaf == 0x1205:
            under, length, position = struct.unpack_from("<IBB", body)
            return f"{again(under)}:{length}+{position}"
        if leaf in (0x1008, 0x1009):
            result, params = self._signature(index, depth + 1)
            return f"{result} {params}"
        raise ValueError(f"unknown type record {leaf:#x}")

    def _signature(self, index: int, depth: int = 0) -> tuple[str, str]:
        """The result, with the way of calling, and the parameters of a function."""
        leaf, body = self.table.records[index]
        is_const = ""
        if leaf == 0x1009:
            result, _, this, call, _, _, arguments = struct.unpack_from("<IIIBBHI", body)
            if this and "const " in self._pointed(this):
                is_const = "const"
        elif leaf == 0x1008:
            result, call, _, _, arguments = struct.unpack_from("<IBBHI", body)
        else:
            raise ValueError(f"no function type: {leaf:#x}")
        listed = self.table.records[arguments][1]
        (count,) = struct.unpack_from("<I", listed)
        params = struct.unpack_from(f"<{count}I", listed, 4)
        told = ", ".join(self.spell(i, depth + 1) if i else "..." for i in params)
        return f"{self.spell(result, depth + 1)} call{call}", f"({told}){is_const}"

    def _pointed(self, pointer: int) -> str:
        leaf, body = self.table.records.get(pointer, (0, b""))
        return self.spell(struct.unpack_from("<I", body)[0]) if leaf == 0x1002 else ""

    # --- lists of members ---------------------------------------------------------------------

    def _walk(self, index: int) -> Iterator[tuple[str, str, int, int, int]]:
        """(what, name, type, offset or slot, attributes) of each member; also of a class's."""
        if record := self.table.aggregate(index):
            index = record[4]
        leaf, body = self.table.records.get(index, (0, b""))
        if leaf != 0x1203:
            return
        at = 0
        while at + 2 <= len(body):
            if body[at] >= 0xF0:  # padding
                at += max(body[at] & 0x0F, 1)
                continue
            (sub,) = struct.unpack_from("<H", body, at)
            attributes, under = struct.unpack_from("<HI", body, at + 2)
            at, prefixed, value = at + 8, sub < 0x1500, 0
            if sub in (0x1405, 0x150D):
                value, at = numeric(body, at)
                name, at = name_at(body, at, prefixed)
                yield "field", name, under, value, attributes
            elif sub == 0x1400:
                value, at = numeric(body, at)
                yield "base", "", under, value, attributes
            elif sub in (0x1401, 0x1402):
                pointer, at = numeric(body, at + 4)
                value, at = numeric(body, at)
                if sub == 0x1401:
                    yield "virtual base", "", under, value << 16 | pointer, attributes
            elif sub == 0x1404:
                yield from self._walk(under)
            elif sub in (0x140B, 0x1511):
                if attributes >> 2 & 7 in _INTRODUCES:
                    (value,) = struct.unpack_from("<I", body, at)
                    at += 4
                name, at = name_at(body, at, prefixed)
                yield "method", name, under, value, attributes
            elif sub in (0x1407, 0x150F):
                name, at = name_at(body, at, prefixed)
                yield from self._overloads(name, under)
            elif sub in (0x1408, 0x1510, 0x1512):
                name, at = name_at(body, at, prefixed)
                yield "type", name, under, 0, attributes
            elif sub in (0x1403, 0x1406, 0x150C, 0x150E):  # friend function, static member
                _, at = name_at(body, at, prefixed)
            elif sub in (0x0403, 0x1502):  # an enumerator: its value stands where a type would
                value, at = numeric(body, at - 4)
                name, at = name_at(body, at, sub == 0x0403)
                yield "enumerator", name, 0, value, attributes
            elif sub == 0x140C:
                at += 4
            elif sub not in (0x1409, 0x140A):  # those hold no more than a type
                raise ValueError(f"unknown member record {sub:#x}")

    def _overloads(self, name: str, index: int) -> Iterator[tuple[str, str, int, int, int]]:
        _, body = self.table.records[index]
        at = 0
        while at + 8 <= len(body):
            attributes, _, under = struct.unpack_from("<HHI", body, at)
            at, value = at + 8, 0
            if attributes >> 2 & 7 in _INTRODUCES:
                (value,) = struct.unpack_from("<I", body, at)
                at += 4
            yield "overload", name, under, value, attributes


def _free(name: str, facts: dict[str, Fact]) -> str:
    """The name, or with a number behind it if it is taken."""
    taken, number = name, 1
    while taken in facts:
        number += 1
        taken = f"{name}#{number}"
    return taken
