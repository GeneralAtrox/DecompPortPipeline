"""Matched functions as examples for a dossier, see `matching.dossier`: one of the same unit, and one of
another unit that works with the same types and functions, see `core.idiom_index`.

They come from the sources that earlier waves kept, and only from one that still stands: its hash is
that of the ledger, its verdicts are remembered, and the lint has nothing to say of it.
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from arch import get_adapter
from core.filelock import read_json
from core.headers.snapshot import MANIFEST, snapshot_root
from core.wave.idiom_index import Features, IdiomIndex, LiveMatches, NoExample, Subject
from core.onboard.onboard import Workspace
from core.onboard.prepare_inputs import Function, Program, scope_of
from core.onboard.prepare_types import Evidence, evidence_of
from core.stamp import slug
from matching.code_aside import masked
from matching.dossier import MAX_NEIGHBOR_BYTES, golden_neighbors
from matching.starter.starter import pretty_name
from modes.mode_b.records import read_mode_b, record_of

MAX_COMPARED = 8  # of a unit's functions, those of the same class first
MAX_OTHER_BYTES = 700  # of the one from another unit
MAX_BOTH_BYTES = 1400  # the dossier still leaves room for the style card and the inline functions


class _FrozenMatches(IdiomIndex):
    """Same-unit fallback for older snapshots. No recipes or cross-unit index."""

    def text_of(self, name: str) -> str:
        entry = self.ledger.get(name)
        if not entry or entry.header_wave_id != self.header_wave_id:
            raise NoExample("it was verified with other headers")
        return self.source(name)


def _local_declarations(text: str) -> bool:
    code, _ = masked(text.replace("\\\n", ""))
    code = re.sub("[\U000f0000-\U0010ffff]", " ", code)
    return bool(re.search(r"\b(?:struct|class|union)\b|\bextern\b\s*(?:\{|[^;{}]*\([^;{}]*\)[^;{}]*;)", code))


class Neighbors:
    """`units` maps every function to its unit. Without an `index` only the same unit is asked."""

    def __init__(
        self, workspace: str | os.PathLike[str], units: Mapping[str, str], index: IdiomIndex | None = None,
        header_wave_id: str = "",
    ) -> None:
        if index is None and header_wave_id:
            index = _FrozenMatches(workspace, header_wave_id)
        self.index, self.units = index, units
        self.live = index or LiveMatches(workspace)
        self._read = index.text_of if index else self.live.source
        self.matched: dict[str, list[str]] = {}
        for name, entry in sorted(self.live.ledger.items()):
            if entry.is_match and units.get(name):
                self.matched.setdefault(units[name], []).append(name)
        self._code: dict[tuple[str, str, int], str] = {}

    def _code_of(self, name: str, text: str, limit: int = MAX_NEIGHBOR_BYTES) -> str:
        """The function's own text, or empty if it can't be shown."""
        key = name, text, limit
        if key not in self._code:
            self._code[key] = "" if _local_declarations(text) else "".join(
                golden_neighbors(text, "", {pretty_name(name)}, limit)
            )
        return self._code[key]

    def _shown(self, name: str) -> str:
        try:
            return self._code_of(name, self._read(name))
        except NoExample:
            return ""

    def of(self, function: str, wanted: Features | None = None) -> tuple[str, ...]:
        """Two of the same unit, or one and the nearest of the other units."""
        other = self._of_other_units(function, wanted) if self.index and wanted else ""
        scope = scope_of(function)
        others = [name for name in self.matched.get(self.units.get(function, ""), ()) if name != function]
        others.sort(key=lambda name: scope_of(name) != scope)
        shown = {pretty_name(name): code for name in others[:MAX_COMPARED] if (code := self._shown(name))}
        room = min(MAX_NEIGHBOR_BYTES, MAX_BOTH_BYTES - len(other.encode("utf-8")))
        found = golden_neighbors("\n\n".join(shown.values()), pretty_name(function), shown.keys(), room)
        return (*found[:1], other) if other else found

    def _of_other_units(self, function: str, wanted: Features) -> str:
        found = self.index.nearest(function, self.units.get(function, ""), wanted)
        codes = (self._code_of(name, text, MAX_OTHER_BYTES) for name, text in found)
        return next(filter(None, codes), "")


def evidence(program: Program, function: Function) -> Evidence:
    """What the function's code in one program says of it."""
    adapter, code = get_adapter(function.record.arch), function.record.raw_bytes
    targets = dict.fromkeys(adapter.extract_outgoing_refs(code, function.va))
    callees = [program.names[va] for va in targets if va in program.names]
    return evidence_of(function.name, callees, adapter.disasm(code, function.va), function.va)


def open_index(
    workspace: Workspace, header_id: str, wave_id: str | None, placed: Mapping[str, tuple[Program, Function]],
    programs: Sequence[Program], verdict: Callable[[Function], tuple[str, str | None]], packets: Path,
) -> IdiomIndex | None:  # fmt: skip
    """The index of the workspace as it stands now; None without headers, same-unit only for older snapshots.

    `wave_id` is the wave that the headers are frozen in, `verdict` tells a function's compiler and
    the mode it is capped at, and `packets` is the folder of the starters."""
    root = workspace.root
    try:
        known = read_json(workspace.output / "headers.json")
    except ValueError:
        known = None
    newest = known.get("wave_id") if isinstance(known, dict) else None
    if not header_id:
        return None
    if wave_id != newest:
        return _FrozenMatches(root, header_id)
    targets = [p for p in programs if p.binary.build.role == "target"]
    proven_otherwise = read_mode_b(root)
    is_mode_a = workspace.project.default_mode == "mode_a"

    def subject(name: str) -> Subject | None:
        if name not in placed:
            return None
        program, function = placed[name]
        holding = [p for p in targets if name in p.functions]
        found = [verdict(p.functions[name]) for p in holding]
        is_capped = any(cap not in (None, "mode_a") for _, cap in found)
        return Subject(
            function.unit, frozenset(p.binary.build.id for p in holding),
            lambda: evidence(program, function).features, verdict(function)[0],
            not is_mode_a or is_capped or record_of(function.unit, proven_otherwise) is not None,
            packets / "units" / slug(function.unit) / slug(name) / "starter.cpp",
        )  # fmt: skip

    index = IdiomIndex(root, header_id)
    waves = list(snapshot_root(root).glob(f"*/{MANIFEST}"))
    builds = {p.binary.build.id for p in targets}
    index.refresh(subject, len(builds), is_first_wave=wave_id is not None and len(waves) == 1)
    return index
