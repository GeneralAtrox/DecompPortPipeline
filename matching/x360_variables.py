"""The variables of a source file, compared with those of the program also where no function that was
judged uses them.

A variable lies beside others, so one that the program does not have moves them, and one that it has
with other contents is wrong wherever it is used. Its addresses lead to functions, which show where
these are. A header of the kit can bring variables along that no source asks for. Those are told by
what these headers have by themselves.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence, Set
from dataclasses import dataclass, field

from formats.base import SymbolDef
from formats.coff_debug import declared_variables
from formats.object_unit import ObjectUnit
from matching.x360_binding import CONTENT, UNPROVEN, WORD, Binder, KnownNames, Problem
from matching.x360_code import CompiledFunction, Target, is_anonymous
from matching.x360_kit import contents_of
from matching.x360_names import UNNAMED, decorated_name
from matching.x360_remade import Remade
from matching.x360_unit import CompiledCode, ObjectCode

_ASIDE = (".debug", ".drectve", ".pdata", ".xdata")  # what the linker and the debugger read
_VIRTUAL = "??_7"  # the table of a class: it leads to its methods
_THREAD = ".tls"  # variables of a thread, which are refused where they are used
_STARTS, _INITIALIZER = ".CRT$X", "??__E"  # the table of what runs before `main`
_OF_UNIT = re.compile(r"#u\d+$")  # what `merged_unit` adds to a name that two units have
_VALUE = re.compile(r"(?<![?$])\$[0-9A-Z]")  # a number or an address, given to a template


@dataclass
class Variables:
    problems: list[Problem] = field(default_factory=list)
    tied: dict[str, int] = field(default_factory=dict)  # names that only a variable's contents speak for
    of_kit: set[str] = field(default_factory=set)
    refused: set[str] = field(default_factory=set)  # nobody knows them, and what they lead to is judged


def _plain(code: CompiledCode) -> ObjectUnit:
    return code.unit if isinstance(code, ObjectCode) else code.plain


def _targets(code: CompiledCode, own: CompiledFunction) -> dict[str, Target]:
    """Every variable that the code has a place for."""
    unit = _plain(code)
    if isinstance(code, ObjectCode):
        return {
            symbol.name: Target("data", symbol.name, 0, (symbol.section_index, symbol.offset))
            for symbol in unit.symbols if symbol.section_index is not None
        }  # fmt: skip
    return {row.name: code.target(row.va, own) for row in code.rows if row.from_unit and not row.is_function}


def _named(unit: ObjectUnit, known: KnownNames) -> list[tuple[SymbolDef, bool]]:
    """(symbol, whether every program with the source has it) of each variable that has a name in
    the source, and of each table of virtual methods that the project knows. What is replaceable is
    dropped where nothing uses it. One of a thread has no address that could be compared, so it only
    counts where the project does not know it."""
    sections = {section.index: section for section in unit.sections}
    declared, found = {symbol for symbol, _, _ in declared_variables(unit)}, []
    for symbol in unit.symbols:
        section = sections.get(symbol.section_index)
        is_table = symbol.name.startswith(_VIRTUAL) and known.mapped(symbol.name) is not None
        if not symbol.size or symbol.name not in declared and not is_table and not _is_named(symbol.name):
            continue
        if symbol.storage_class == "common":  # of C, without a value; it can be in another file too
            found.append((symbol, True))
        elif section is None or section.executable or section.name.startswith(_ASIDE):
            continue
        elif section.name.startswith(_THREAD) and known.mapped(symbol.name) is not None:
            continue
        elif symbol.storage_class in ("external", "static"):
            found.append((symbol, not section.is_comdat))
    return found


def _is_named(name: str) -> bool:
    return not is_anonymous(name) and not name.startswith((".", "??_", "@", "__"))


def _is_start(unit: ObjectUnit, symbol: SymbolDef) -> bool:
    """Whether this is the compiler's own entry for what sets a variable before `main`."""
    section = next((own for own in unit.sections if own.index == symbol.section_index), None)
    if section is None or not section.name.startswith(_STARTS) or symbol.size != 4:
        return False
    sites = [site for site in unit.relocs_by_section.get(section.index, ()) if site.offset == symbol.offset]
    return len(sites) == 1 and sites[0].target_name.startswith(_INITIALIZER) and not sites[0].addend


def variables_of(
    code: CompiledCode, units: Sequence[ObjectUnit], judged, known: KnownNames, tied: Mapping[str, int], remade: Remade
) -> Variables:
    """Compare the variables of the source. One that nobody knows and nothing uses is refused: it
    would only be there to move the others, or in the place of one that the program has."""
    own = code.function(judged.name)
    binder, found, targets = Binder(known, code, own, judged.va - own.entry), Variables(), _targets(code, own)
    unit, lost = _plain(code), []
    for symbol, is_kept in _named(unit, known):
        name, va = symbol.name, known.mapped(symbol.name)
        if va is None:
            lost.append((symbol, is_kept))
        elif symbol.storage_class == "common":
            binder.lead(WORD, Target("name", name, 0), va, own.entry)
            if any(known.image.read_va(va, symbol.size)):
                binder.report(CONTENT, own.entry, f"{name} has no value in the source, and one at {va:#x}")
        elif name in targets:
            binder.lead(WORD, targets[name], va, own.entry)
        elif is_kept:
            binder.report(UNPROVEN, own.entry, f"{name} is in the source, and the linker has left no trace of it")
    binder.compare_contents()
    found.tied = binder.unproven
    for symbol, is_kept in lost:
        if symbol.name in tied or symbol.name in found.tied or _is_start(unit, symbol):
            continue
        if _is_of_kit(units, symbol.name, remade):
            found.of_kit.add(symbol.name)
            continue
        if not is_kept and not _is_of_project(units, symbol.name, remade):
            continue
        found.refused.add(symbol.name)
        why = f"{symbol.name} is in the source, and nothing says where the program has it"
        binder.report(UNPROVEN, own.entry, why)
    found.problems = binder.problems
    return found


def _is_of_kit(units: Sequence[ObjectUnit], name: str, remade: Remade) -> bool:
    """Whether each unit that has a variable has it from the kit."""
    plain = _OF_UNIT.sub("", name)
    having = [n for n, unit in enumerate(units) if any(s.name == plain and s.size for s in unit.symbols)]
    return bool(having) and all(
        plain in remade.of_kit[n] and remade.of_kit[n][plain] == contents_of(units[n], plain) for n in having
    )


def _is_of_project(units: Sequence[ObjectUnit], name: str, remade: Remade) -> bool:
    """Whether something that any file can have, as the member of a template, is defined by the
    project: its text has the name, and that of the class or function around it. What a template of
    the kit has depends on the project too, where that gives it a value or an address."""
    plain = _OF_UNIT.sub("", name)
    said = decorated_name(plain)
    parts = said.parts[-2:] if said else (plain[1:].split("@")[0],)  # one inside a function is not read
    own = {part for part in parts if part != UNNAMED}
    return any(
        _VALUE.search(plain) or own <= text.names
        for unit, text in zip(units, remade.texts) if any(s.name == plain and s.size for s in unit.symbols)
    )  # fmt: skip


def led_to(code: CompiledCode, known: KnownNames, left_out: Set[str], refused: Set[str] = frozenset()) -> set[str]:
    """The functions that a variable of the program leads to, by the object without /GL. `left_out`
    are variables that do not count, as those of the kit, and `refused` some that do."""
    unit = _plain(code)
    sections = {section.index: section for section in unit.sections}
    symbols = {symbol.name: symbol for symbol in unit.symbols}
    mapped = {s.section_index for s in unit.symbols if s.name in refused or known.mapped(s.name) is not None}
    skipped = [symbols[name] for name in left_out if name in symbols]
    waiting = [
        section.index for section in unit.sections
        if not section.executable and not section.name.startswith(_ASIDE)
        and (not section.is_replaceable or section.index in mapped)
    ]  # fmt: skip
    seen, found = set(waiting), set()
    while waiting:
        index = waiting.pop()
        for site in unit.relocs_by_section.get(index, ()):
            if any(own.section_index == index and 0 <= site.offset - own.offset < own.size for own in skipped):
                continue
            target = symbols.get(site.target_name)
            if target is None or target.section_index is None:
                continue
            if sections[target.section_index].executable:
                found.add(_function_at(unit, target, site.addend))
            elif target.section_index not in seen:
                seen.add(target.section_index)
                waiting.append(target.section_index)
    return found & code.functions.keys()


def _function_at(unit: ObjectUnit, target: SymbolDef, distance: int) -> str:
    """The function of a relocation, which can name the start of its section instead; "" for a place
    inside of one, as the tables of exceptions have them: these belong to that function."""
    at = target.offset + distance
    there = (s.name for s in unit.symbols if s.is_function and s.section_index == target.section_index and s.offset == at)
    return target.name if target.is_function and not distance else next(there, "")
