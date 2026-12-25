"""What the type records of a unit say of its variables: how far apart the elements of each row in one are. The name of
a `static` variable only tells its type if it is one of a function, and no listing says what a variable is made of."""
from __future__ import annotations

import math
import struct
from collections import defaultdict
from collections.abc import Iterator

from core.type_records import RecordReader
from formats.object_unit import ObjectUnit
from projects.msvc_names import row_of
from projects.msvc_target import steady_name
from symbols.debug_model import DebugFormatError
from symbols.pdb_types import name_at

_SYMBOLS, _TYPES = ".debug$S", ".debug$T"
_VARIABLES = (0x1007, 0x1008)  # `static` ones, and all others
_SIGNATURES = (1, 2)  # which stand ahead of the first record, but not in the sections of single functions


class RowTypes:
    """A name is told without its scope there: what several variables of one name do not agree in is not known."""

    def __init__(self, unit: ObjectUnit) -> None:
        self._types: dict[str, set[int]] = defaultdict(set)  # {name: the types of all that have it}
        found = next((one for one in unit.sections if one.name == _TYPES), None)
        self._reader = RecordReader(found.read(0, found.size)) if found is not None else None
        for section in unit.sections:
            if section.name == _SYMBOLS:
                for name, index in _variables(section.read(0, section.size)):
                    self._types[steady_name(name).rpartition("::")[2]].add(index)

    def steps(self, name: str, at: int) -> frozenset[int]:
        """How long the elements are of each row in a variable that has the byte `at` in its first element."""
        if self._reader is None or name.startswith("??"):
            return frozenset()
        own = name.removeprefix("_")
        try:
            some = self._types.get(own, ())  # a `const` one of a function
            if "@?" in name and not some:
                return frozenset(self._named(own, at))
            some = some or self._types.get(own.removeprefix("?").partition("@")[0], ())
            each = [frozenset(self._reader.rows_at(index, at)) for index in some]
        except (struct.error, DebugFormatError, ValueError):
            return frozenset()
        return frozenset.intersection(*each) if each else frozenset()

    def _named(self, name: str, at: int) -> Iterator[int]:
        """The same of a variable within a function, which may have no record, but a name that tells its type."""
        rows, element = row_of(name) or ([], "")
        table, index = self._reader.table, 0
        if isinstance(element, str):
            own = ((one, table.aggregate(one)) for one in table.records)
            index = next((one for one, found in own if found and found[1] == element and table.describe(one)[1]), 0)
            element = table.describe(index)[1] if index else 0
        for one in (math.prod(rows[row:]) * element for row in range(len(rows) + 1)):
            if one:
                yield from [one] if at < one else []
                at %= one
        yield from self._reader.rows_at(table.resolve(index), at) if index else ()


def _variables(data: bytes) -> Iterator[tuple[str, int]]:
    """(name, type) of each variable that the records of a section describe."""
    at = 4 if len(data) >= 4 and struct.unpack_from("<I", data)[0] in _SIGNATURES else 0
    while at + 4 <= len(data):
        length, kind = struct.unpack_from("<HH", data, at)
        if kind in _VARIABLES:
            yield name_at(data, at + 14, True)[0], struct.unpack_from("<I", data, at + 4)[0]
        at += 2 + max(length, 2)
