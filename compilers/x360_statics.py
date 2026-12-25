"""Where the linker put the static variables of a unit.

The linker's map leaves them out, but its program database has them, by the name in the source.
The object made without /GL says which symbol each of those names is.
"""
from __future__ import annotations

import re
import struct
from collections import defaultdict
from typing import Hashable, Iterable, Mapping

from formats.base import FormatError
from formats.coff_debug import declared_variables, variable_records
from formats.object_unit import ObjectUnit
from formats.xenon_pe import XenonImage, parse_xenon_pe
from symbols.pdb_msf import MsfFile
from symbols.pdb_reader import _modules, _old_or_new_dbi

_FUNCTION = re.compile(r"^ [0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8}) f ", re.M | re.I)
Key = tuple[str, str]  # (name in the source, symbol of the function around it)


def _placed(pdb: bytes, image: XenonImage, functions: Mapping[int, str]) -> set[tuple[Key, int]]:
    """Every variable of the program database with its address."""
    msf = MsfFile(pdb)
    dbi = msf.stream(3)
    _, module_bytes, layout, _, _ = _old_or_new_dbi(dbi)
    bases = {section.index: section.va for section in image.sections}
    found = set()
    for _, stream, size in _modules(msf, dbi, layout[0], module_bytes, layout[1]):
        if stream is None or not size:
            continue
        data = msf.stream(stream)

        def address(place: int) -> int | None:
            offset, segment = struct.unpack_from("<IH", data, place)
            return bases[segment] + offset if segment in bases else None

        for name, place, around in variable_records(data, 4, size):
            va = address(place)
            scope = functions.get(address(around), "") if around is not None else ""
            if va is not None:
                found.add(((name, scope), va))
    return found


def _pairs(symbols: Iterable[tuple[Hashable, str]], places: Iterable[tuple[Hashable, int]]) -> dict[str, int]:
    """Symbol and address of every key that has exactly one of each."""
    left, right = defaultdict(set), defaultdict(set)
    for key, symbol in symbols:
        left[key].add(symbol)
    for key, va in places:
        right[key].add(va)
    return {
        next(iter(own)): next(iter(right[key]))
        for key, own in left.items()
        if len(own) == len(right.get(key, ())) == 1
    }


def static_addresses(
    pdb: bytes, unit: ObjectUnit, image: XenonImage, functions: Mapping[int, str]
) -> dict[str, int]:
    """{symbol of `unit`: address} of its static variables. `functions` are the names by address.
    One that cannot be told from another is left out."""
    statics = {symbol.name for symbol in unit.symbols if symbol.storage_class == "static"}
    wanted = {((name, scope), symbol) for symbol, name, scope in declared_variables(unit) if symbol in statics}
    try:
        placed = _placed(pdb, image, functions)
    except (FormatError, struct.error) as error:
        raise FormatError(f"the linker's program database cannot be read: {error}") from error
    found = _pairs(wanted, placed)
    # What is in a function that was expanded elsewhere is listed there: go by the name alone.
    taken = set(found.values())
    rest = {(key[0], symbol) for key, symbol in wanted if symbol not in found}
    return found | _pairs(rest, {(key[0], va) for key, va in placed if va not in taken})


def with_static_variables(map_text: str, pdb: bytes, unit: ObjectUnit, dll: bytes) -> str:
    """The linker's map, with a row for each static variable of the unit in the form of its own."""
    image = parse_xenon_pe(dll)
    functions = {int(va, 16): name for name, va in _FUNCTION.findall(map_text)}
    rows = []
    for name, va in sorted(static_addresses(pdb, unit, image, functions).items()):
        section = image.section_at(va)
        rows.append(f" {section.index:04x}:{va - section.va:08x}       {name:<26} {va:08x}       unit.obj")
    return "\n".join([map_text.rstrip(), "", *rows, ""])
