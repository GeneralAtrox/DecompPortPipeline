"""What the compiler makes of a source when it is asked in another way, as evidence of what became of
something in it.

With /Ob0 no function is expanded in another. So one that is called there, and nowhere in the code
that is judged, was expanded; one that is not called there either is only named in code that is never
made. With /Od also the code that can never run is there, and all that it calls. Units that are judged
together can call each other, so what one refers to is looked for in all of them.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence, Set
from dataclasses import replace
from functools import cached_property

from compilers.x360.drivers import Stage, unit_name
from formats.object_unit import ObjectUnit
from matching.multi_ver import CompileError
from matching.x360.code import Target
from matching.x360.kit import Contents, Kit
from matching.x360.unit import CompiledCode, ObjectCode
from projects.x360.preprocessed import Preprocessed

_NOWHERE = -1  # the section of a function, for data of another unit than its own


def reached(
    code: CompiledCode, roots: Set[str], stops: Set[str] = frozenset(), ends: Set[str] = frozenset()
) -> set[str]:
    """The functions that these refer to, also by way of variables and of others, but not of `stops`.
    One of `ends` is found, and what only it refers to is not."""
    return set(roots) | _reached_in([code], roots, stops, ends)


def _reached_in(
    codes: Sequence[CompiledCode], roots: Set[str], stops: Set[str], ends: Set[str] = frozenset()
) -> set[str]:
    """The same in all units of a program. A name that one of them only refers to leads to the unit
    that defines it for the others, and what a unit keeps to itself is only its own."""
    public = [_public(code) for code in codes] if len(codes) > 1 else []
    waiting = [(at, name) for at, code in enumerate(codes) for name in sorted(roots & code.functions.keys())]
    seen: set[tuple[int, str | tuple[int, int]]] = set(waiting)
    while waiting:
        at, name = waiting.pop()
        own = codes[at].function(name)
        targets = [(at, place.target) for place in own.fields]
        while targets:
            there, target = targets.pop()
            if target.kind == "name":
                targets += [(number, names[target.name]) for number, names in enumerate(public) if target.name in names]
            elif target.kind == "function" and (there, target.name) not in seen:
                if target.name not in stops and target.name in codes[there].functions:
                    seen.add((there, target.name))
                    if target.name not in ends:
                        waiting.append((there, target.name))
            elif target.kind == "data" and (there, target.place) not in seen:
                seen.add((there, target.place))
                around = own if there == at else replace(own, section=_NOWHERE)
                targets += [(there, place.target) for place in codes[there].block(target, around, 16).fields]
    return {name for _, name in seen if isinstance(name, str)}


def _public(code: ObjectCode) -> dict[str, Target]:
    """What a unit defines for the others."""
    found = {}
    for symbol in code.unit.symbols:
        if symbol.storage_class == "external" and symbol.section_index is not None:
            kind = "function" if symbol.name in code.functions else "data"
            found[symbol.name] = Target(kind, symbol.name, 0, (symbol.section_index, symbol.offset))
    return found


class Remade:
    """`sources` are (text, whether it is C) of the units that are judged together, and `read` the
    text of each as the compiler reads it, with the kit that it uses. Nothing is compiled before it
    is asked for."""

    def __init__(
        self, stage: Stage, sources: Sequence[tuple[str, bool]], flags: Sequence[str], headers: Mapping[str, str],
        read: Sequence[tuple[Preprocessed, Kit]],
    ) -> None:  # fmt: skip
        self._stage, self._sources, self._headers = stage, sources, headers
        # A warning can be new here, and is no error.
        self._flags = [flag for flag in flags if flag not in ("/GL", "/WX")]
        self.texts, self._kits = [text for text, _ in read], [kit for _, kit in read]

    def _compiled(self, flags: Sequence[str]) -> list[ObjectUnit]:
        return [
            self._stage.compile(text, flags, self._headers, is_c=is_c, unit=unit_name(number)).unit()
            for number, (text, is_c) in enumerate(self._sources)
        ]

    @cached_property
    def unexpanded(self) -> list[ObjectUnit]:
        """Raises CompileError, as `unoptimized` does."""
        return self._compiled([*self._flags, "/Ob0"])

    @cached_property
    def unoptimized(self) -> list[ObjectUnit]:
        return self._compiled([*(flag for flag in self._flags if not flag.startswith("/O")), "/Od", "/Ob0"])

    def used_by(self, roots: Set[str], stops: Set[str] = frozenset()) -> set[str]:
        """The functions that these call or are made of. None where the source cannot be compiled in
        this way: then nothing shows that one was expanded."""
        try:
            return _reached_in([ObjectCode(unit) for unit in self.unexpanded], roots, stops)
        except CompileError:
            return set()

    def named_by(self, roots: Set[str], stops: Set[str] = frozenset(), ends: Set[str] = frozenset()) -> set[str]:
        """The same with those that are only called in code that can never run. Raises CompileError."""
        return _reached_in([ObjectCode(unit) for unit in self.unoptimized], roots, stops, ends)

    @cached_property
    def of_kit(self) -> list[Mapping[str, Contents]]:
        """The variables that the kit's headers give each unit."""
        return [kit.variables for kit in self._kits]
