"""The other functions and variables of a source file, which have to be the program's own as well.

A compiler makes a function out of more than its text: it expands other functions into it, and
learns from them what a call leaves alone. A source with a wrong function beside the right one has
not been shown to be right. So each function that the source brings along is compared with the
original at its own address, and one whose address nobody knows is refused.

There is one kind that the original cannot have: a function that was expanded wherever it is used,
which the game's linker dropped. All that is left of it is in functions that were compared. The
verdict lists these. Only what no code and no variable refers to any more counts as one, and one that
the source itself defines has to be called where nothing is expanded.

Functions and variables show each other's addresses, so they are compared in turns until neither has
anything new: a function that only a table of the program leads to is judged like any other.
"""
from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from compilers.x360_drivers import unit_name
from formats.base import FormatError
from formats.coff_debug import function_files
from formats.object_unit import ObjectUnit
from formats.xenon_pe import SymbolOverlay, XenonImage
from matching.x360_binding import ADDRESS, KnownNames, Problem
from matching.x360_identity import NAME, name_problem, places_of
from matching.x360_remade import Remade, reached
from matching.x360_unit import CompiledCode, ObjectCode
from matching.x360_variables import led_to, variables_of

UNVERIFIED, SIBLING = "unverified_sibling", "sibling_mismatch"
_ONE_FILE = "?A0x"  # in the name of what is in an unnamed namespace
COMPILER_MADE = ("??__E", "??__F", "??_G", "??_E", "$")
Place = tuple[int, int]  # address and size, which is 0 if it is not given


@dataclass
class Siblings:
    problems: list[Problem] = field(default_factory=list)
    verified: dict[str, Place] = field(default_factory=dict)
    tied: dict[str, int] = field(default_factory=dict)  # names that only their use speaks for
    expanded: list[str] = field(default_factory=list)  # functions that nothing refers to any more


def with_places(image: XenonImage, overlay: SymbolOverlay, given: Mapping[str, Place]) -> SymbolOverlay:
    """The project's names with those of `given`, which may add functions to them and not contradict
    them. Raises ValueError where they do."""
    if not given:
        return overlay
    known = KnownNames(image, overlay)
    for name, (va, _) in given.items():
        if va % 4 or not image.is_executable(va):
            raise ValueError(f"{name} cannot be at {va:#x}: that is not code, and only a function can be given")
        if wrong := name_problem(known, name, va):
            raise ValueError(wrong.message)
    return SymbolOverlay(
        {**overlay.names, **{name: va for name, (va, _) in given.items()}},
        {**overlay.functions, **{va: size for va, size in given.values() if size}},
        overlay.labels, overlay.shared,
    )  # fmt: skip


def _size(code: CompiledCode, name: str, known: KnownNames, va: int) -> int:
    """What the program says, then what the project says. If neither does, what was compiled: it ends
    where nothing goes on, so what follows in the original is not a part of it."""
    entry = known.image.pdata.at(va)
    if entry:
        return entry.function_bytes
    function = code.function(name)
    return known.overlay.functions.get(va) or len(function.code) - function.entry


def check_unit(
    code: CompiledCode, units: Sequence[ObjectUnit], judged, known: KnownNames, verify, remade: Remade
) -> Siblings:
    """`judged` is the verdict on the function that was asked for, `verify` is `verify_function`, and
    `units` are the objects that `code` was made of."""
    found = Siblings(tied=dict(judged.unproven))
    found.tied[judged.name] = judged.va
    waiting = [name for name in code.functions if name != judged.name]
    while True:
        while located := {name: places for name in waiting if (places := _places(known, found, name))}:
            for name, places in located.items():
                _check(code, name, sorted(places), known, verify, found)
            waiting = [name for name in waiting if name not in located]
        variables = variables_of(code, units, judged, known, found.tied, remade)
        new = {name: va for name, va in variables.tied.items() if name not in found.tied}
        found.tied |= new
        if not any(name in new for name in waiting):
            break
    found.problems += variables.problems
    _tie(found, "the variables", variables.tied)
    located = code.functions.keys() - set(waiting)
    left = set(waiting) - reached(code, located | led_to(code, known, variables.of_kit, variables.refused))
    found.expanded = sorted(_expanded(code, units, left, located, remade))
    for name in sorted(set(waiting) - set(found.expanded)):
        why = f"{name} is in the source, and nothing says where the program has it: give its address"
        found.problems.append(Problem(UNVERIFIED, 0, why))
    return found


def is_of_source(name: str, files: Mapping[str, str], source: str) -> bool:
    """Whether the source itself defines a function, and neither a header nor the compiler."""
    return files.get(name, "").endswith("\\" + source) and not name.startswith(COMPILER_MADE)


def _expanded(
    code: CompiledCode, units: Sequence[ObjectUnit], left: set[str], located: set[str], remade: Remade
) -> set[str]:
    """Those of `left`, which nothing refers to, that a linker drops because all that is left of them
    is in other functions. What a header brings along may also be there for other sources. The linker
    that makes the code itself also drops what the object without /GL has no section of its own for."""
    found, asked = set(), set()
    for number, unit in enumerate(units):
        files, own = function_files(unit), ObjectCode(unit).functions
        sections = {section.index: section for section in unit.sections}
        for name in left & own.keys():
            section, symbol = sections[own[name].section_index], own[name]
            is_ours = any(is_of_source(name, files, f"{unit_name(number)}.{end}") for end in ("c", "cpp"))
            if section.is_replaceable and not is_ours:
                found.add(name)
            elif (section.is_comdat or code.is_ltcg) and (
                section.is_replaceable or symbol.storage_class == "static" or _ONE_FILE in name
            ):
                asked.add(name)
    return found | (asked & remade.used_by(located) if asked else set())


def _places(known: KnownNames, found: Siblings, name: str) -> frozenset[int]:
    """Where a function is: by its name, or because a function that was judged calls it there."""
    places = places_of(known, name)
    return places or (frozenset({found.tied[name]}) if name in found.tied else frozenset())


def _check(code: CompiledCode, name: str, places: list[int], known: KnownNames, verify, found: Siblings) -> None:
    refused = []
    for va in places:
        try:
            verdict = verify(code, name, known.image, va, _size(code, name, known, va), known)
        except FormatError as error:
            refused.append(Problem(SIBLING, 0, f"{name} at {va:#x}: {error}"))
            continue
        if verdict.accepted:
            found.verified[name] = va, verdict.size
            _tie(found, name, {**verdict.unproven, name: va})
            return
        first = verdict.problems[0]
        kind = NAME if first.kind == NAME else SIBLING
        refused.append(Problem(kind, first.offset, f"{name} at {va:#x}: {first.kind}: {first.message}"))
    found.problems.append(refused[0])


def _tie(found: Siblings, user: str, places: Mapping[str, int]) -> None:
    for own, there in places.items():
        if found.tied.setdefault(own, there) != there:
            why = f"{own} is at {found.tied[own]:#x} for one function of the source, and at {there:#x} for {user}"
            found.problems.append(Problem(ADDRESS, 0, why))


def words_of(known: KnownNames, place: Place) -> tuple[int, ...]:
    va, size = place
    return struct.unpack(f">{size // 4}I", known.image.read_va(va, size // 4 * 4))
