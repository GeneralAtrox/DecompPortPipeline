"""Where the linker put the static variables of a unit.

The linker's map leaves them out, but its program database has them, by the name in the source.
The object made without /GL says which symbol each of those names is. A function can have one name
in several blocks. Then the first contents tell them apart, and the order in the source does so for
those that start the same.
"""
from __future__ import annotations

import re
import struct
from collections import defaultdict
from typing import Callable, Hashable, Iterable, Mapping, Sequence

from formats.base import FormatError
from formats.coff_debug import declared_variables, variable_records
from formats.object_unit import ObjectUnit
from formats.xenon_pe import XenonImage, parse_xenon_pe
from symbols.readers.pdb_msf import MsfFile
from symbols.readers.pdb import _modules, _old_or_new_dbi

_FUNCTION = re.compile(r"^ [0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8}) f ", re.M | re.I)
_MOST_PADDING = 7
Key = tuple[str, str]  # (name in the source, symbol of the function around it)
Fits = Callable[[str, int], bool]  # whether what a symbol starts with is at an address


def _placed(pdb: bytes, image: XenonImage, functions: Mapping[int, str]) -> list[tuple[Key, int]]:
    """Every variable of the program database with its address, in the order of the records."""
    msf = MsfFile(pdb)
    dbi = msf.stream(3)
    _, module_bytes, layout, _, _ = _old_or_new_dbi(dbi)
    bases = {section.index: section.va for section in image.sections}
    found = {}
    for _, stream, size in _modules(msf, dbi, layout[0], module_bytes, layout[1]):
        if stream is None or not size:
            continue
        data = msf.stream(stream)

        def address(place: int) -> int | None:
            offset, segment = struct.unpack_from("<IH", data, place)
            return bases[segment] + offset if segment in bases else None

        for name, place, around in variable_records(data, 4, min(size, len(data))):
            va = address(place)
            scope = functions.get(address(around), "") if around is not None else ""
            if va is not None:
                found[(name, scope), va] = None
    return list(found)


def _contents(unit: ObjectUnit, image: XenonImage) -> Fits:
    symbols = {symbol.name: symbol for symbol in unit.symbols}
    sections = {section.index: section for section in unit.sections}

    def fits(name: str, va: int) -> bool:
        symbol = symbols[name]
        content = sections[symbol.section_index].read(symbol.offset, symbol.size)
        # The size of a symbol goes to the next one, and what is between them is not its own.
        size = max(len(content.rstrip(b"\0")), len(content) - _MOST_PADDING, min(len(content), 1))
        sites = unit.relocs_by_section.get(symbol.section_index, ())
        holes = {site.offset - symbol.offset + at for site in sites for at in range(4)}
        try:
            theirs = image.read_va(va, size)
        except FormatError:
            return False
        return all(own == other or at in holes for at, (own, other) in enumerate(zip(content, theirs)))

    return fits


def _matched(symbols: Sequence[str], places: Sequence[int], fits: Fits, is_ordered: bool) -> dict[str, int]:
    """The addresses of symbols that share a name in the source. Either list can have more: a block
    that is never run is left out of the object or of the program. So a symbol gets an address if
    neither fits anything else, and the order counts only between as many of each that all fit."""
    found: dict[str, int] = {}
    fitting = {symbol: [va for va in places if fits(symbol, va)] for symbol in symbols}
    while True:
        users = defaultdict(list)
        for symbol, own in fitting.items():
            for va in own:
                users[va].append(symbol)
        single = {symbol: own[0] for symbol, own in fitting.items() if len(own) == 1}
        sure = {symbol: va for symbol, va in single.items() if len(users[va]) == 1}
        if not sure:
            break
        found |= sure
        fitting = {symbol: own for symbol, own in fitting.items() if symbol not in sure}
    if is_ordered:
        alike = defaultdict(list)
        for symbol, own in fitting.items():
            alike[tuple(own)].append(symbol)
        for own, sharing in alike.items():
            if len(own) == len(sharing) and all(users[va] == sharing for va in own):
                found |= zip(sharing, own)
    return found


def _pairs(
    symbols: Iterable[tuple[Hashable, str]], places: Iterable[tuple[Hashable, int]], fits: Fits, is_ordered: bool
) -> dict[str, int]:
    left, right, found = defaultdict(dict), defaultdict(dict), {}
    for key, symbol in symbols:
        left[key][symbol] = None
    for key, va in places:
        right[key][va] = None
    for key, own in left.items():
        found |= _matched(list(own), list(right.get(key, ())), fits, is_ordered)
    return found


def static_addresses(
    pdb: bytes, unit: ObjectUnit, image: XenonImage, functions: Mapping[int, str]
) -> dict[str, int]:
    """{symbol of `unit`: address} of its static variables. `functions` are the names by address.
    One that cannot be told from another is left out."""
    statics = {symbol.name for symbol in unit.symbols if symbol.storage_class == "static"}
    wanted = [((name, scope), symbol) for symbol, name, scope in declared_variables(unit) if symbol in statics]
    try:
        placed = _placed(pdb, image, functions)
    except (FormatError, struct.error) as error:
        raise FormatError(f"the linker's program database cannot be read: {error}") from error
    fits = _contents(unit, image)
    found = _pairs(wanted, placed, fits, is_ordered=True)
    # What is in a function that was expanded elsewhere is listed there: go by the name alone.
    taken = set(found.values())
    rest = [(key[0], symbol) for key, symbol in wanted if symbol not in found]
    others = [(key[0], va) for key, va in placed if va not in taken]
    return found | _pairs(rest, others, fits, is_ordered=False)


def with_static_variables(map_text: str, pdb: bytes, unit: ObjectUnit, dll: bytes) -> str:
    """The linker's map, with a row for each static variable of the unit in the form of its own."""
    image = parse_xenon_pe(dll)
    functions = {int(va, 16): name for name, va in _FUNCTION.findall(map_text)}
    rows = []
    for name, va in sorted(static_addresses(pdb, unit, image, functions).items()):
        section = image.section_at(va)
        rows.append(f" {section.index:04x}:{va - section.va:08x}       {name:<26} {va:08x}       unit.obj")
    return "\n".join([map_text.rstrip(), "", *rows, ""])
