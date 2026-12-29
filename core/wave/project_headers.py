"""Resolve the same header tree for packet types, matching and promotion."""
from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from core.cleanroom import assert_clean_room_path
from core.codec import SchemaError, require
from core.config import load_config
from core.filelock import read_json
from core.headers.compile import flag_defines
from core.headers.snapshot import load_snapshot, snapshot_root, verify_snapshot_intact
from core.headers.sources import HeaderSources
from core.onboard.headers import current_wave, header_roots, refuse_whole_workspace, outermost
from core.onboard.onboard import Workspace
from core.wave.headers import WaveHeaders
from core.wave.profile import resolve_profile
from core.wave.symbol_bind import shared_include_flags

_WAVE_ID = re.compile(r"[A-Za-z0-9][\w.-]*")


def compile_flags(flags: tuple[str, ...], family: str) -> tuple[str, ...]:
    """The build's flags with what makes them compile one source to one object, and no more."""
    found = list(flags)
    if family == "shc":
        if "{src}" not in found:
            found.append("{src}")
        if not any("{obj}" in flag for flag in found):
            found.append("-object={obj}")
        return tuple(found)
    dash = family in ("mwcc", "mwcc_ps2", "gcc", "clang", "gnu_sh")
    compile_only, out = ("-c", ["-o", "{obj}"]) if dash else ("/c", ["/Fo{obj}"])
    if not {"/c", "-c"} & set(found):
        found.append(compile_only)
    if "{src}" not in found:
        found.append("{src}")
    if not any("{obj}" in flag for flag in found):
        found += out
    return tuple(found)


def live_header_id(workspace: Workspace) -> str:
    """`Types.header_id` of the project's own headers as they are now, whatever wave is frozen."""
    from core.onboard.prepare_types import _header_id

    try:
        roots = header_roots(workspace)
    except SchemaError:  # `type_roots` warns of it
        return ""
    return _header_id(HeaderSources(roots)) if roots else ""


def frozen_wave(root: Path, wave_id: str) -> Path:
    """The folder of a wave that is asked for, which has to be intact."""
    require(bool(_WAVE_ID.fullmatch(wave_id)), f"wave {wave_id!r} is no plain name")
    folder = assert_clean_room_path(snapshot_root(root) / wave_id)
    problems = verify_snapshot_intact(folder).problems
    require(not problems, f"wave {wave_id}: {'; '.join(problems[:3])}")
    return folder


def type_roots(
    workspace: Workspace, wave_id: str | None, warnings: list[str]
) -> tuple[list[Path], str | None]:
    """The folders to read types from, and the wave they are frozen in. A wave that is asked for
    has to be intact. Without one the last frozen wave is taken, else the project's own headers."""
    if wave_id is not None:
        folder = frozen_wave(workspace.root, wave_id)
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
    return snapshot.project_folders(folder), snapshot.wave_id


def include_paths(workspace, include_dirs=()):
    profile = resolve_profile(load_config(Path(__file__).resolve().parents[2] / "config.json"),
                              workspace.project)
    paths = []
    for raw in (*profile.shared_include_dirs, *include_dirs):
        path = assert_clean_room_path(Path(raw)).resolve()
        require(path.is_dir(), f"shared include dir does not exist: {path}")
        refuse_whole_workspace(workspace, path, "--include-dir")
        if path not in paths:
            paths.append(path)
    return paths


def include_flags(paths, family):
    if family == "shc":
        return tuple(f"-include={path}" for path in paths)
    return shared_include_flags(paths, family)


def prepare_headers(workspace, wave_id, warnings, include_dirs, key):
    from core.onboard.headers import freeze_headers

    extras = include_paths(workspace, include_dirs)
    if extras and not wave_id:
        active, known = current_wave(workspace)
        previous = list(map(Path, known.get("shared_include_dirs", ()))) if known else []
        if not active or not set(extras) <= set(previous):
            require(not (known or {}).get("promoted_from"),
                    "cannot refreeze live include paths over promoted headers")
            freeze_headers(workspace, key, include_dirs=list(dict.fromkeys(previous + extras)))
    roots, used = type_roots(workspace, wave_id, warnings)
    if used and extras:
        folder = snapshot_root(workspace.root) / used
        origins = load_snapshot(folder).places(folder)
        require(all(any(p.is_relative_to(r) for r in origins) for p in extras),
                f"include directory outside {used}")
    return roots, used


class ProjectHeaders(WaveHeaders):
    def __init__(self, workspace, snapshot, extras):
        super().__init__(workspace, snapshot)
        self.extras = extras
        self.project_roots = header_roots(workspace) if snapshot else ()
        self._flags = {}

    def flags_for(self, build, toolchain, family):
        key = build.id, toolchain.stamp, family
        if key not in self._flags:
            self._flags[key] = self._flags_for(build, toolchain, family)
        return self._flags[key]

    def _flags_for(self, build, toolchain, family):
        if not build.pch:
            return (*self.flags_of(build, toolchain), *include_flags(self.extras, family),
                    *include_flags(self.project_roots, family))
        # PCH flags are checked against the original complete include path.
        flags = (*build.base_cflags, *shared_include_flags(self.extras, family))
        return self.flags_of(replace(build, base_cflags=flags), toolchain)


def resolve_headers(workspace, wave_id, warnings, include_dirs=()):
    from core.onboard.prepare_types import Types

    roots, used = type_roots(workspace, wave_id, warnings)
    folder = snapshot_root(workspace.root) / used if used else None
    extras = include_paths(workspace, include_dirs)
    if folder:
        snapshot = load_snapshot(folder)
        origins = snapshot.places(folder)
        known = read_json(workspace.output / "headers.json", {})
        if used == known.get("wave_id"):
            extras = list(dict.fromkeys([*map(Path, known.get("shared_include_dirs", ())), *extras]))
        for path in extras:
            require(any(path.is_relative_to(root) for root in origins),
                    f"{path} is outside {used}, run prepare --include-dir first")
    else:
        roots = outermost(list(dict.fromkeys([*roots, *extras])))
    primary = next(b for b in workspace.project.builds if b.id == workspace.project.primary_build)
    return ProjectHeaders(workspace, folder, extras), folder, Types(roots, flag_defines(primary.base_cflags))
