"""Several objects of one Xbox 360 program read as one, for a program that the linker made of them.

What a file keeps to itself can have the same name in two files, as a static variable of a header
has. The project's names do not say which of the two they mean. So here none of them keeps its name:
the project then vouches for neither, and code that uses one is refused. Two static functions of one
name are refused at once, as the linker's map does not tell them apart.
"""
from __future__ import annotations

import dataclasses
import re
from collections.abc import Hashable, Iterator, Sequence

from formats.object_unit import ObjectUnit


_MADE = re.compile(r"\$|__[a-z]\w*\$")  # `$SG123`, `__ehfuncinfo$?f@@YAXXZ`


def _is_made(symbol) -> bool:
    """Whether a name is the compiler's, or that of a section or a place in one."""
    is_place = symbol.storage_class in ("section", "label")
    return is_place or symbol.storage_class != "external" and bool(_MADE.match(symbol.name))


def _contents(unit: ObjectUnit, symbol) -> Hashable:
    """What a name stands for, in a form that is the same for every file that has the same."""
    section = next(own for own in unit.sections if own.index == symbol.section_index)
    symbols = {own.name: own for own in unit.symbols}
    sections = {own.index: own for own in unit.sections}
    sites = []
    for site in unit.relocs_by_section.get(section.index, ()):
        name, other = site.target_name, symbols.get(site.target_name)
        if other is not None and other.section_index is not None and _is_made(other):
            is_own = other.section_index == section.index
            name = other.offset if is_own else sections[other.section_index].read(other.offset, other.size)
        sites.append((site.offset, site.kind, name, site.addend))
    return symbol.offset, section.read(0, section.size), tuple(sites)


def _shared_statics(units: Sequence[ObjectUnit]) -> set[str]:
    """The names of static variables that several files have. Raises ValueError for two files that
    give one name to different things otherwise."""
    found: dict[str, tuple[int, ObjectUnit, object]] = {}
    functions, names = set(), set()
    for number, unit in enumerate(units):
        code = {section.index for section in unit.sections if section.executable}
        shared = {section.index for section in unit.sections if section.is_comdat}
        for symbol in unit.symbols:
            if symbol.section_index is None or _is_made(symbol):
                continue
            if symbol.section_index in code:
                functions.add(symbol.name)
            before = found.setdefault(symbol.name, (number, unit, symbol))
            if before[0] == number:
                continue
            is_public = {symbol.storage_class == "external", before[2].storage_class == "external"}
            if is_public == {False} and symbol.name not in functions:
                names.add(symbol.name)
            elif is_public != {True}:
                raise ValueError(f"two units have a {symbol.name} of their own, which cannot be told apart")
            elif symbol.section_index in shared and _contents(unit, symbol) != _contents(*before[1:]):
                raise ValueError(f"two units define {symbol.name} in different ways")
    return names


def _renumbered(
    unit: ObjectUnit, number: int, shared: set[str], sections_before: int, symbols_before: int
) -> ObjectUnit:
    names = {
        symbol.name: f"{symbol.name}#u{number}"
        for symbol in unit.symbols
        if symbol.section_index is not None and (symbol.name in shared or number and _is_made(symbol))
    }

    def moved(index: int | None) -> int | None:
        return None if index is None else index + sections_before

    def sites(own) -> Iterator:
        for site in own:
            name = names.get(site.target_name, site.target_name)
            yield dataclasses.replace(site, target_name=name)

    return dataclasses.replace(
        unit,
        sections=tuple(
            dataclasses.replace(own, index=moved(own.index), associated_with=moved(own.associated_with))
            for own in unit.sections
        ),
        symbols=tuple(
            dataclasses.replace(own, name=names.get(own.name, own.name), section_index=moved(own.section_index))
            for own in unit.symbols
        ),
        relocs_by_section={moved(index): tuple(sites(own)) for index, own in unit.relocs_by_section.items()},
        debug_places={
            moved(index): {at: symbol + symbols_before for at, symbol in places.items()}
            for index, places in unit.debug_places.items()
        },
    )


def merged_unit(units: Sequence[ObjectUnit]) -> ObjectUnit:
    """One object with all that the units have. What the compiler made keeps its name in the first.
    Raises ValueError where two of them use a name for different things."""
    if len(units) == 1:
        return units[0]
    shared = _shared_statics(units)
    sections, symbols, relocs, places = [], [], {}, {}
    for number, unit in enumerate(units):
        last = max((section.index for section in sections), default=0)
        own = _renumbered(unit, number, shared, last, len(symbols))
        sections += own.sections
        symbols += own.symbols
        relocs |= own.relocs_by_section
        places |= own.debug_places
    return dataclasses.replace(
        units[0], sections=tuple(sections), symbols=tuple(symbols), relocs_by_section=relocs, debug_places=places
    )
