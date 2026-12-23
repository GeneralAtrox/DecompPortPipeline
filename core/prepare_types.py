"""The types of `dp.py prepare`: which headers to read, frozen ones first, and the lean header of a
function's class as lines for its dossier."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Sequence

from core.cleanroom import assert_clean_room_path
from core.codec import SchemaError, require
from core.header_index import HeaderTree
from core.header_snapshot import load_snapshot, snapshot_root, verify_snapshot_intact
from core.header_sources import HeaderSources
from core.lean_select import UnitNotFound, project_classes
from core.onboard import Workspace
from core.onboard_headers import current_wave, header_roots
from core.prepare_inputs import scope_of

MAX_TYPE_LINES = 60
_ASIDE = ("//", "#i")  # comments and includes say nothing about the class
_WAVE_ID = re.compile(r"[A-Za-z0-9][\w.-]*")



class Types:
    """The lean header of a function's class, as lines for its dossier."""

    def __init__(self, roots: Sequence[Path], defines: dict[str, str]) -> None:
        self._tree = HeaderTree(HeaderSources(roots), defines) if roots else None
        self._known: dict[str, tuple[str, ...]] = {}

    def of(self, name: str) -> tuple[str, ...]:
        scope = scope_of(name)
        if self._tree is None or not scope:
            return ()
        if scope not in self._known:
            try:
                text = project_classes(self._tree, [scope]).text
            except (UnitNotFound, ValueError):
                text = ""
            lines = [x for x in text.splitlines() if x.strip() and x.lstrip()[:2] not in _ASIDE]
            if len(lines) > MAX_TYPE_LINES:
                lines = [*lines[:MAX_TYPE_LINES], f"… {len(lines) - MAX_TYPE_LINES} more lines"]
            self._known[scope] = tuple(lines)
        return self._known[scope]


def type_roots(
    workspace: Workspace, wave_id: str | None, warnings: list[str]
) -> tuple[list[Path], str | None]:
    """The folders to read types from, and the wave they are frozen in. A wave that is asked for
    has to be intact. Without one the last frozen wave is taken, else the project's own headers."""
    if wave_id:
        require(bool(_WAVE_ID.fullmatch(wave_id)), f"wave {wave_id!r} is no plain name")
        folder = assert_clean_room_path(snapshot_root(workspace.root) / wave_id)
        problems = verify_snapshot_intact(folder).problems
        require(not problems, f"wave {wave_id}: {'; '.join(problems[:3])}")
    else:
        folder, known = current_wave(workspace)
        if folder is None:
            if known:
                warnings.append("the wave that headers.json names is damaged; read the live headers")
            try:
                return header_roots(workspace), None
            except SchemaError as error:  # types are an extra; a clean-room refusal still raises
                warnings.append(f"no types: {error}")
                return [], None
    snapshot = load_snapshot(folder)
    return [folder / "headers" / root.name for root in snapshot.header_roots], snapshot.wave_id
