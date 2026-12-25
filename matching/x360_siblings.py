"""The other functions and variables of a source file, which have to be the program's own as well.

A compiler makes a function out of more than its text: it expands other functions into it, and
learns from them what a call leaves alone. A source with a wrong function beside the right one has
not been shown to be right. So each function that the source brings along is compared with the
original at its own address, and one whose address nobody knows is refused.

There is one kind that the original cannot have: an inline function that was expanded wherever it is
used, which the game's linker dropped. All that is left of it is in functions that were compared. The
verdict lists these, and only what nothing refers to any more counts as one.
"""
from __future__ import annotations

import struct
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

from formats.base import FormatError
from formats.xenon_pe import SymbolOverlay, XenonImage
from matching.x360_binding import ADDRESS, UNPROVEN, WORD, Binder, KnownNames, Problem
from matching.x360_code import CompiledFunction, Target, is_anonymous
from matching.x360_identity import NAME, name_problem, places_of
from matching.x360_unit import CompiledCode, ObjectCode

UNVERIFIED, SIBLING = "unverified_sibling", "sibling_mismatch"
_TLS = ".tls"
Place = tuple[int, int]  # address and size, which is 0 if it is not given


@dataclass
class Siblings:
    problems: list[Problem] = field(default_factory=list)
    verified: dict[str, Place] = field(default_factory=dict)
    tied: dict[str, int] = field(default_factory=dict)  # names that only their use speaks for
    expanded: list[str] = field(default_factory=list)  # inline functions that nothing refers to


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


def check_functions(code: CompiledCode, judged, known: KnownNames, verify) -> Siblings:
    """`judged` is the verdict on the function that was asked for. `verify` is `verify_function`."""
    found = Siblings(tied=dict(judged.unproven))
    found.tied[judged.name] = judged.va
    waiting = [name for name in code.functions if name != judged.name]
    while waiting:
        located = {name: places for name in waiting if (places := _places(known, found, name))}
        if not located:
            break
        for name, places in located.items():
            _check(code, name, sorted(places), known, verify, found)
        waiting = [name for name in waiting if name not in located]
    found.expanded = sorted(_replaceable(code, waiting) - _reached(code, set(code.functions) - set(waiting)))
    for name in sorted(set(waiting) - set(found.expanded)):
        why = f"{name} is in the source, and nothing says where the program has it: give its address"
        found.problems.append(Problem(UNVERIFIED, 0, why))
    return found


def _replaceable(code: CompiledCode, names: list[str]) -> set[str]:
    """Those that every file with them has a copy of, so that a linker keeps none that is not used."""
    unit = code.unit if isinstance(code, ObjectCode) else code.plain
    sections = {section.index for section in unit.sections if section.is_replaceable}
    return {symbol.name for symbol in unit.symbols if symbol.section_index in sections} & set(names)


def _reached(code: CompiledCode, roots: set[str]) -> set[str]:
    """The functions that these refer to, also by way of others and of variables."""
    waiting, found, seen = sorted(roots), set(roots), set()
    while waiting:
        own = code.function(waiting.pop())
        targets = [place.target for place in own.fields]
        while targets:
            target = targets.pop()
            if target.kind == "function" and target.name not in found and target.name in code.functions:
                found.add(target.name)
                waiting.append(target.name)
            elif target.kind == "data" and target.place not in seen:
                seen.add(target.place)
                targets += [place.target for place in code.block(target, own, 16).fields]
    return found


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
            for own, there in {**verdict.unproven, name: va}.items():
                if found.tied.setdefault(own, there) != there:
                    why = f"{own} is at {found.tied[own]:#x} for one function of the source, and at {there:#x} for {name}"
                    found.problems.append(Problem(ADDRESS, 0, why))
            return
        first = verdict.problems[0]
        kind = NAME if first.kind == NAME else SIBLING
        refused.append(Problem(kind, first.offset, f"{name} at {va:#x}: {first.kind}: {first.message}"))
    found.problems.append(refused[0])


def _variables(code: CompiledCode, own: CompiledFunction) -> Iterator[tuple[Target, bool]]:
    """(variable, whether the source defines it for the whole program) of each that has a name of its
    own. What a header of the kit defines is replaceable, or static."""
    unit = code.unit if isinstance(code, ObjectCode) else code.plain
    rows = {} if isinstance(code, ObjectCode) else {row.name: row.va for row in code.rows if row.from_unit}
    sections = {section.index: section for section in unit.sections}
    for symbol in unit.symbols:
        section = sections.get(symbol.section_index)
        if section is None or section.executable or section.name.startswith((_TLS, ".debug", ".drectve")):
            continue
        if symbol.storage_class not in ("external", "static") or not symbol.size or not _is_named(symbol.name):
            continue
        is_public = symbol.storage_class == "external" and not section.is_comdat
        if isinstance(code, ObjectCode):
            yield Target("data", symbol.name, 0, (section.index, symbol.offset)), is_public
        elif symbol.name in rows:
            yield code.target(rows[symbol.name], own), is_public


def _is_named(name: str) -> bool:
    return not is_anonymous(name) and not name.startswith((".", "??_", "@", "__"))


def check_variables(code: CompiledCode, judged, known: KnownNames, tied: Mapping[str, int]) -> list[Problem]:
    """Compare the variables of the source that no judged function may have used. One that nobody
    knows and nothing uses is refused: it would only be there to move the others."""
    own = code.function(judged.name)
    binder = Binder(known, code, own, judged.va - own.entry)
    for target, is_public in _variables(code, own):
        va = known.mapped(target.name)
        if va is not None:
            binder.lead(WORD, target, va, own.entry)
        elif is_public and target.name not in tied:
            why = f"{target.name} is in the source, and nothing says where the program has it"
            binder.report(UNPROVEN, own.entry, why)
    binder.compare_contents()
    return binder.problems


def words_of(known: KnownNames, place: Place) -> tuple[int, ...]:
    va, size = place
    return struct.unpack(f">{size // 4}I", known.image.read_va(va, size // 4 * 4))
