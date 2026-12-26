"""What the compiler makes of a source when it is asked in another way, as evidence of what became of
something in it.

With /Ob0 no function is expanded in another. So one that is called there, and nowhere in the code
that is judged, was expanded; one that is not called there either is only named in code that is never
made. With nothing but its preprocessor lines, a source has only what the kit's headers define.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence, Set
from functools import cached_property

from compilers.x360_drivers import Stage, unit_name
from formats.object_unit import ObjectUnit
from matching.multi_ver import CompileError
from matching.x360_unit import CompiledCode, ObjectCode
from modes.lint_text import comments, joined

_MADE = ("$", "??_C@")
Contents = tuple[bytes, tuple]  # of a variable, and what its addresses lead to


def reached(code: CompiledCode, roots: Set[str], stops: Set[str] = frozenset()) -> set[str]:
    """The functions that these refer to, also by way of variables and of others, but not of `stops`."""
    waiting, found, seen = sorted(roots), set(roots), set()
    while waiting:
        own = code.function(waiting.pop())
        targets = [place.target for place in own.fields]
        while targets:
            target = targets.pop()
            if target.kind == "function" and target.name not in found | stops and target.name in code.functions:
                found.add(target.name)
                waiting.append(target.name)
            elif target.kind == "data" and target.place not in seen:
                seen.add(target.place)
                targets += [place.target for place in code.block(target, own, 16).fields]
    return found


def _directives(text: str) -> str:
    """The preprocessor lines of a file, without comments."""
    whole = joined(text)
    for at, comment in reversed(list(comments(whole))):
        blank = "".join("\n" if letter == "\n" else " " for letter in comment)
        whole = whole[:at] + blank + whole[at + len(comment) :]
    lines = whole.split("\n")
    return "\n".join(line if line.lstrip().startswith(("#", "%:")) else "" for line in lines) + "\n"


def contents_of(unit: ObjectUnit, name: str, depth: int = 3) -> Contents:
    """What a variable holds. A string that it leads to has another name in every object."""
    symbols = {symbol.name: symbol for symbol in unit.symbols}
    sections, symbol, sites = {section.index: section for section in unit.sections}, symbols[name], []
    if symbol.section_index is None:
        return bytes(symbol.size), ()
    for site in unit.relocs_by_section.get(symbol.section_index, ()):
        if not 0 <= site.offset - symbol.offset < symbol.size:
            continue
        other, there = symbols.get(site.target_name), site.target_name
        if other and other.section_index is not None and other.name.startswith(_MADE) and depth:
            there = contents_of(unit, other.name, depth - 1)
        sites.append((site.offset - symbol.offset, site.kind, there, site.addend))
    return sections[symbol.section_index].read(symbol.offset, symbol.size), tuple(sites)


class Remade:
    """`sources` are (text, whether it is C) of the units that are judged together. Nothing is
    compiled before it is asked for."""

    def __init__(
        self, stage: Stage, sources: Sequence[tuple[str, bool]], flags: Sequence[str], headers: Mapping[str, str]
    ) -> None:
        self._stage, self._sources, self._headers = stage, sources, headers
        self._flags = [flag for flag in flags if flag != "/GL"]

    def _compiled(self, sources: Sequence[tuple[str, bool]], headers: Mapping[str, str], *more: str) -> list[ObjectUnit]:
        """Nothing where a source cannot be compiled in this way: then there is no evidence."""
        try:
            return [
                self._stage.compile(text, [*self._flags, *more], headers, is_c=is_c, unit=unit_name(number)).unit()
                for number, (text, is_c) in enumerate(sources)
            ]
        except CompileError:
            return []

    @cached_property
    def _unexpanded(self) -> list[ObjectCode]:
        return [ObjectCode(unit) for unit in self._compiled(self._sources, self._headers, "/Ob0")]

    def used_by(self, roots: Set[str], stops: Set[str] = frozenset()) -> set[str]:
        """The functions that these call or are made of."""
        found = set()
        for code in self._unexpanded:
            found |= reached(code, roots & code.functions.keys(), stops)
        return found

    @cached_property
    def of_kit(self) -> list[dict[str, Contents]]:
        """The variables that the kit's headers give each unit."""
        sources = [(_directives(text), is_c) for text, is_c in self._sources]
        headers = {name: _directives(text) for name, text in self._headers.items()}
        found = [
            {
                symbol.name: contents_of(unit, symbol.name)
                for symbol in unit.symbols
                if symbol.storage_class != "section" and symbol.size
            }
            for unit in self._compiled(sources, headers)
        ]
        return found or [{} for _ in sources]
