"""What the compiler makes of a source when it is asked in another way, as evidence of what became of
something in it.

With /Ob0 no function is expanded in another. So one that is called there, and nowhere in the code
that is judged, was expanded; one that is not called there either is only named in code that is never
made. With /Od also the code that can never run is there, and all that it calls.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence, Set
from functools import cached_property

from compilers.x360_drivers import Stage, unit_name
from formats.object_unit import ObjectUnit
from matching.multi_ver import CompileError
from matching.x360_kit import Contents, Kit
from matching.x360_unit import CompiledCode, ObjectCode
from projects.x360_preprocessed import Preprocessed


def reached(
    code: CompiledCode, roots: Set[str], stops: Set[str] = frozenset(), ends: Set[str] = frozenset()
) -> set[str]:
    """The functions that these refer to, also by way of variables and of others, but not of `stops`.
    One of `ends` is found, and what only it refers to is not."""
    waiting, found, seen = sorted(roots), set(roots), set()
    while waiting:
        own = code.function(waiting.pop())
        targets = [place.target for place in own.fields]
        while targets:
            target = targets.pop()
            if target.kind == "function" and target.name not in found | stops and target.name in code.functions:
                found.add(target.name)
                if target.name not in ends:
                    waiting.append(target.name)
            elif target.kind == "data" and target.place not in seen:
                seen.add(target.place)
                targets += [place.target for place in code.block(target, own, 16).fields]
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
            return _reached_in(self.unexpanded, roots, stops)
        except CompileError:
            return set()

    def named_by(self, roots: Set[str], stops: Set[str] = frozenset(), ends: Set[str] = frozenset()) -> set[str]:
        """The same with those that are only called in code that can never run. Raises CompileError."""
        return _reached_in(self.unoptimized, roots, stops, ends)

    @cached_property
    def of_kit(self) -> list[Mapping[str, Contents]]:
        """The variables that the kit's headers give each unit."""
        return [kit.variables for kit in self._kits]


def _reached_in(
    units: Sequence[ObjectUnit], roots: Set[str], stops: Set[str], ends: Set[str] = frozenset()
) -> set[str]:
    found = set()
    for unit in units:
        code = ObjectCode(unit)
        found |= reached(code, roots & code.functions.keys(), stops, ends)
    return found
