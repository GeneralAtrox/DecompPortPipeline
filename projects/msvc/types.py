"""What the type records of a unit say of its variables: how far apart the elements of each row in one are. The name of
a `static` variable only tells its type if it is one of a function, and no listing says what a variable is made of.

Records that are damaged tell nothing, not even those ahead of the damage."""
from __future__ import annotations

import math
import re
import struct
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping
from functools import cached_property

from core.headers.type_records import RecordReader
from formats.base import SymbolDef
from formats.object_unit import ObjectUnit
from projects.msvc.elements import Held, function_of, row_of
from projects.msvc.target import steady_name
from symbols.readers.debug_model import DebugFormatError
from symbols.readers.pdb_types import name_at, records_in

_SYMBOLS, _TYPES = ".debug$S", ".debug$T"
_VARIABLES = (0x1007, 0x1008)  # `static` ones, and all others
_PLACE, _NAME = 8, 14  # where such a record says which place it is of, and its name
_SIGNATURES = (1, 2)  # which stand ahead of the first record, but not in the sections of single functions
_SCALAR = re.compile(r"@[0-4](?:[C-KMNO]|_[JKNW])[A-D]\Z")  # the name of a variable that is one number
_UNNAMED = "__unnamed"
_DAMAGE = (struct.error, ValueError, RecursionError)


class RowTypes:
    """`unit` has the records. `plain` is the same one as it was compiled without them: the names that are asked for are
    its own, and the numbers behind several variables of one name are others there. A name is told without its scope in the
    records, but each says which variable it is of. Of one that no record is known to be of, only what all of its name
    agree in is known."""

    def __init__(self, unit: ObjectUnit, plain: ObjectUnit | None = None) -> None:
        self._unit, self._plain = unit, plain
        self._types: dict[str, set[int]] = defaultdict(set)  # {name: the types of all that have it}
        self._own: dict[str, set[int]] = defaultdict(set)  # {variable: its type}
        self._reader: RecordReader | None = None
        try:
            self._read()
        except _DAMAGE:
            self._reader = None

    def _read(self) -> None:
        for section in self._unit.sections:
            if section.name != _SYMBOLS:
                continue
            places = self._unit.debug_places.get(section.index, {})
            for at, name, index in _variables(section.read(0, section.size)):
                self._types[steady_name(name).rpartition("::")[2]].add(index)
                if at + _PLACE in places:
                    self._own[self._unit.symbols[places[at + _PLACE]].name].add(index)
        found = next((one for one in self._unit.sections if one.name == _TYPES), None)
        self._reader = RecordReader(found.read(0, found.size)) if found is not None else None

    def steps(self, name: str, at: int) -> frozenset[int]:
        """How long the elements are of each row in a variable that has the byte `at` in its first element."""
        if self._reader is None or name.startswith("??"):
            return frozenset()
        try:
            some = self._types_of(name)
            if some is None:
                return self._named(name.removeprefix("_"), at)
            return _agreed(self._reader.rows_at(index, at) for index in some)
        except _DAMAGE:
            return frozenset()

    def leads(self, name: str) -> bool:
        """Whether a variable has any pointer in it, or nobody knows."""
        if _SCALAR.search(name):
            return False
        try:
            some = self._types_of(name) if self._reader is not None else None
            if not some:
                row = row_of(name.removeprefix("_")) if self._reader is not None else None
                held = row[1] if row is not None else None
                some = self._classes(held.name, function_of(name)) if isinstance(held, Held) else ()
            return not some or any(map(self._reader.has_pointer, some))
        except _DAMAGE:
            return True

    def _types_of(self, name: str) -> set[int] | None:
        """The types that a variable may have. None if it has no record, as one within a function."""
        theirs = self._pairs.get(name, set()) if "#" in name else {name}
        if theirs and all(one in self._own for one in theirs):
            return set().union(*(self._own[one] for one in theirs))
        own = name.partition("#")[0].removeprefix("_")
        if "@?" in own:
            return self._types.get(own)  # a `const` one of a function
        return self._types.get(own) or self._types.get(own.removeprefix("?").partition("@")[0], set())

    @cached_property
    def _pairs(self) -> Mapping[str, set[str]]:
        """{variable of the plain unit: what the same functions refer to in the other one}"""
        found: dict[str, set[str]] = defaultdict(set)
        if self._plain is None:
            return found
        theirs = {one.name: one for one in self._unit.symbols if one.is_function and one.section_index is not None}
        for one in self._plain.symbols:
            if not one.is_function or one.section_index is None or one.name not in theirs or "#" in one.name:
                continue
            pairs = list(zip(_references(self._plain, one), other := _references(self._unit, theirs[one.name])))
            is_same = len(pairs) == len(other) and all(
                a[:2] == b[:2] and a[2].partition("#")[0] == b[2].partition("#")[0] for a, b in pairs)  # fmt: skip
            for a, b in pairs if is_same else ():
                found[a[2]].add(b[2])
        return found

    def _named(self, name: str, at: int) -> frozenset[int]:
        """The same of a variable within a function, which may have no record, but a name that tells its type."""
        rows, element = row_of(name) or ([], 0)
        classes = self._classes(element.name, function_of(name)) if isinstance(element, Held) else []
        inner: frozenset[int] = frozenset()
        if classes:
            sizes = {self._size(one, element) for one in classes}
            element = sizes.pop() if len(sizes) == 1 else 0
        if not isinstance(element, int) or not element:
            return frozenset()
        found = set()
        for one in (math.prod(rows[row:]) * element for row in range(len(rows) + 1)):
            if one:
                found |= {one} if at < one else set()
                at %= one
        held = row_of(name)[1]
        if classes and not held.is_pointer:
            inner = _agreed(self._reader.rows_at(one, at) for one in classes)
        return inner | found

    def _size(self, index: int, held: Held) -> int:
        if held.is_pointer:
            return self._reader.table.member_pointer(index, is_function=held.is_function)
        return self._reader.size_of(index)

    def _classes(self, name: str, function: str | None) -> list[int]:
        """The classes that may be meant by a name in a function: one of the whole unit, or one of its own."""
        ends = f"::{function}::{name}" if function else f"::{name}"
        plain = "" if function and name == _UNNAMED else name  # such a class is only known where it is written
        every = sorted({one[1] for one in self._reader.definitions.values()})
        return [self._reader.named(one)[0] for one in every if one == plain or f"::{one}".endswith(ends)]


def _agreed(each: Iterable[frozenset[int]]) -> frozenset[int]:
    every = list(each)
    return frozenset.intersection(*every) if every else frozenset()


def _references(unit: ObjectUnit, function: SymbolDef) -> list[tuple[int, int, str]]:
    """(place in the function, what is added, target) of each"""
    start, end = function.offset, function.offset + function.size
    return [
        (one.offset - start, one.addend, one.target_name)
        for one in unit.relocs_by_section.get(function.section_index, ()) if start <= one.offset < end
    ]  # fmt: skip


def _variables(data: bytes) -> Iterator[tuple[int, str, int]]:
    """(where its record is, name, type) of each variable that the records of a section describe."""
    start = 4 if len(data) >= 4 and struct.unpack_from("<I", data)[0] in _SIGNATURES else 0
    for at, kind, body in records_in(data, start):
        if kind in _VARIABLES:
            if len(body) < _NAME - 4:
                raise DebugFormatError(f"the record of a variable at {at:#x} is cut short")
            yield at, name_at(body, _NAME - 4, True)[0], struct.unpack_from("<I", body)[0]
