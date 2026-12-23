"""Matched functions of the same unit as examples for a dossier, see `matching.dossier`.

They come from the sources that earlier waves kept, and only from one whose hash is still that of
the ledger: a text that somebody changed since shows no match.
"""
from __future__ import annotations

import os
from collections.abc import Mapping

from core.orch_matched import MatchedSources
from core.orch_support import read_ledger
from core.prepare_inputs import scope_of
from matching.dossier import golden_neighbors
from matching.starter import pretty_name

MAX_COMPARED = 8  # of a unit's functions, those of the same class first


class Neighbors:
    """`units` maps every function to its unit. A source is read and parsed once."""

    def __init__(self, workspace: str | os.PathLike[str], units: Mapping[str, str]) -> None:
        self.ledger = read_ledger(workspace).functions
        self.sources = MatchedSources(workspace)
        self.units = units
        self.matched: dict[str, list[str]] = {}
        for name, entry in sorted(self.ledger.items()):
            if entry.is_match and units.get(name):
                self.matched.setdefault(units[name], []).append(name)
        self._code: dict[str, str] = {}

    def _code_of(self, name: str) -> str:
        """The matched function's own text, or empty if it can't be shown."""
        if name not in self._code:
            source = self.sources.load(self.ledger[name])
            text = source.decode("utf-8", "replace") if source else ""
            self._code[name] = "".join(golden_neighbors(text, "", {pretty_name(name)}))
        return self._code[name]

    def of(self, function: str) -> tuple[str, ...]:
        scope = scope_of(function)
        others = [name for name in self.matched.get(self.units.get(function, ""), ()) if name != function]
        others.sort(key=lambda name: scope_of(name) != scope)
        shown = {pretty_name(name): code for name in others[:MAX_COMPARED] if (code := self._code_of(name))}
        return golden_neighbors("\n\n".join(shown.values()), pretty_name(function), shown.keys())
