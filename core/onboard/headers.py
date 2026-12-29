"""Stage 3 of onboarding (`dp.py onboard --until headers`): freeze the project's headers, and a
PCH for each build that has one, as a wave that never changes.

Every folder that a build's flags include is frozen with them, the compiler's own too, so nothing
that a compile reads can change under a wave. A wave is kept for as long as what it was made from
stays the same. A change makes the next one.
A build whose compiler cannot run here gets no PCH, and `headers.json` says why.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from compilers.catalogue import CATALOGUE
from compilers.registry import CompilerRegistry, load_registry
from core.cleanroom import assert_clean_room_input, assert_clean_room_path
from core.codec import require
from core.filelock import FileLock, read_json
from core.headers.compile import HeaderCompiler
from core.headers.escape import absolute_folders, change_folders, include_folders
from core.headers.snapshot import (
    PchSource,
    create_snapshot,
    load_snapshot,
    next_wave_id,
    snapshot_root,
    verify_snapshot_intact,
)
from core.headers.sources import frozen_files
from core.onboard.onboard import Workspace, write_outputs
from core.schema import BuildSpec
from core.stamp import hash_file
from matching.multi_ver import run_compiler

HEADERS_SCHEMA = "onboard-headers/1"
FIRST_WAVE = "wave-001"
PCH_TIMEOUT_S = 180.0
_WAVE = re.compile(r"wave-\d+")
_SYSTEM_HEADERS = ("stdio.h", "stddef.h", "windows.h", "cstdio", "ddraw.h")  # where one of these lies


def header_roots(workspace: Workspace) -> list[Path]:
    """`header_roots` of the project, or without them the folders of the builds' PCH headers.

    A folder inside another one of the list is part of that one. The workspace itself is refused:
    it holds the frozen copies too.
    """
    project = workspace.project
    named = project.header_roots or tuple(
        Path(build.pch.header).parent.as_posix() for build in project.builds if build.pch
    )
    found = []
    for text in dict.fromkeys(named):
        root = assert_clean_room_input(workspace.root, text)
        require(root.is_dir(), f"header_roots: no folder {text}")
        refuse_whole_workspace(workspace, root, f"header_roots: {text!r}")
        found.append(root)
    return outermost(found)


def refuse_whole_workspace(workspace: Workspace, root: Path, what: str) -> None:
    require(
        not workspace.root.is_relative_to(root),
        f"{what} holds the whole workspace; name the folder of the headers",
    )


def outermost(folders: list[Path]) -> list[Path]:
    return [f for f in folders if not any(f != other and f.is_relative_to(other) for other in folders)]


def included_roots(workspace: Workspace, roots: list[Path]) -> list[Path]:
    """The project's own folders of headers, and all others that the flags of a build
    name and that exist."""
    found = list(roots)
    for build in workspace.project.builds:
        folders = include_folders(build.base_cflags)
        if build.default_compiler and build.default_compiler.startswith("shc_"):
            folders += [f.split("=", 1)[1] for f in build.base_cflags if f.startswith("-include=")]
        for text in folders:
            if not (workspace.root / text).is_dir():
                continue
            root = assert_clean_room_input(workspace.root, os.fspath(workspace.root / text))
            refuse_whole_workspace(workspace, root, f"base_cflags of {build.id}: {text!r}")
            if root not in found:
                found.append(root)
    return outermost(found)


def _is_system(root: Path, roots: list[Path]) -> bool:
    """Whether a folder belongs to a compiler or an SDK. Its types are none of the project's."""
    return root not in roots and any((root / name).is_file() for name in _SYSTEM_HEADERS)


def pch_header(workspace: Workspace, build: BuildSpec, roots: list[Path]) -> Path:
    """The file of the build's PCH header. The workspace may lie apart from the sources, so a path
    that leads nowhere from there is looked for below `roots`, where it is the end of one file's."""
    text = build.pch.header
    given = assert_clean_room_path(workspace.root / text)
    if given.is_file():
        return given
    parts = tuple(part.casefold() for part in Path(text).parts)
    found = [
        path for root in roots for path in frozen_files(root)
        if tuple(part.casefold() for part in path.parts[-len(parts) :]) == parts
    ]  # fmt: skip
    require(bool(found), f"{build.id}: no pch header {text} in the workspace or header_roots")
    listed = ", ".join(map(str, found[:4]))
    require(len(found) == 1, f"{build.id}: the pch header {text} may be any of {listed}")
    return found[0]


def compile_flags(workspace: Workspace, build: BuildSpec, roots: list[Path]) -> tuple[str, ...]:
    """The build's flags as a compile that reads its PCH, with every include folder absolute, so
    that a snapshot can redirect it. A folder that is not there is left out."""

    def full(text: str) -> str | None:
        path = assert_clean_room_path(workspace.root / text)
        return str(path) if path.is_dir() else None

    if not build.pch:
        from core.wave.project_headers import compile_flags as for_object, include_flags

        family = CATALOGUE[build.default_compiler].family
        flags = absolute_folders(build.base_cflags, workspace.root)
        return for_object((*flags, *include_flags(roots, family)), family)

    flags = list(change_folders(build.base_cflags, full))
    header = pch_header(workspace, build, roots)
    for folder in dict.fromkeys((header.parent, *roots)):
        if str(folder) not in flags:
            flags += ["/I", str(folder)]
    home = workspace.root / ".work" / "pch" / build.id  # nothing is written there
    wanted = {"/FI": header.name, "/Yu": header.name, "/Fp": str(home / build.pch.pch_name)}
    for option, value in wanted.items():
        if not any(flag.startswith(option) for flag in flags):
            flags.append(f"{option}{value}")
    flags += [word for word in ("/c", "{src}", "/Fo{obj}") if word not in flags]
    return tuple(flags)


def pch_sources(
    workspace: Workspace,
    roots: list[Path],
    registry: CompilerRegistry,
    runner: Callable[..., Path] = run_compiler, include_dirs=(),
) -> tuple[list[tuple[str, PchSource]], list[dict[str, str]]]:
    """One header compiler per target, plus any reference PCH needed by the workspace."""
    sources, skipped = [], []
    for build in workspace.project.builds:
        if not build.pch and (build.role != "target" or not build.default_compiler):
            continue
        compiler = build.default_compiler
        reason = found = None
        if compiler not in CATALOGUE:
            reason = f"no known default_compiler: {compiler}"
        else:
            found = registry.resolve(compiler)
            if found.toolchain is None:
                reason = f"{compiler} cannot run here: {found.reason or found.kind}"
        if reason:
            skipped.append({"build_id": build.id, "reason": reason})
            continue
        if include_dirs:
            from core.wave.project_headers import include_flags

            flags = include_flags(include_dirs, CATALOGUE[compiler].family)
            build = replace(build, base_cflags=(*build.base_cflags, *flags))
        header = HeaderCompiler(
            build.id, found.toolchain, compile_flags(workspace, build, roots),
            timeout_s=PCH_TIMEOUT_S, runner=runner,
        )  # fmt: skip
        sources.append((compiler, PchSource(header, compiler)))
    return sources, skipped


def _key(workspace: Workspace, roots: list[Path], sources, skipped, ingest_key: str) -> str:
    """Everything that a wave is made from. Where the workspace lies is not part of it."""
    here = str(workspace.root)
    facts = {
        "schema": HEADERS_SCHEMA,
        "ingest": ingest_key,
        "headers": [
            [path.relative_to(root).as_posix(), hash_file(path), index]
            for index, root in enumerate(roots)
            for path in frozen_files(root)
        ],
        "pch": [
            [
                source.compiler.build_id,
                source.profile,
                [flag.replace(here, "{ws}") for flag in source.compiler.flags],
                source.compiler.toolchain.stamp,
            ]
            for _, source in sources
        ],
        "skipped": [entry["build_id"] for entry in skipped],
    }
    return hashlib.sha256(json.dumps(facts, sort_keys=True).encode()).hexdigest()


def _next_wave(workspace: Workspace) -> str:
    base = snapshot_root(workspace.root)
    waves = [p.name for p in base.glob("wave-*") if p.is_dir() and _WAVE.fullmatch(p.name)]
    return next_wave_id(max(waves, key=lambda n: int(n[5:]))) if waves else FIRST_WAVE


def current_wave(workspace: Workspace) -> tuple[Path | None, dict[str, Any] | None]:
    """The folder of the wave that `headers.json` names, if it is still intact, and that file."""
    try:
        known = read_json(workspace.output / "headers.json")
    except ValueError:
        return None, None
    if not isinstance(known, dict) or not _WAVE.fullmatch(str(known.get("wave_id"))):
        return None, None
    folder = snapshot_root(workspace.root) / known["wave_id"]
    return (folder, known) if verify_snapshot_intact(folder) else (None, known)


def freeze_headers(
    workspace: Workspace,
    ingest_key: str,
    *,
    registry: CompilerRegistry | None = None, include_dirs=(),
    runner: Callable[..., Path] = run_compiler,
) -> tuple[dict[str, Any], bool]:
    """Returns `headers.json`'s content, and whether its wave was there already."""
    roots = header_roots(workspace)
    require(bool(roots or include_dirs), "the project names no header_roots and no pch header: nothing to freeze")
    registry = registry or load_registry(workspace.root)
    sources, skipped = pch_sources(workspace, roots, registry, runner, include_dirs)
    every = included_roots(workspace, list(dict.fromkeys([*roots, *include_dirs])))
    system = [root for root in every if _is_system(root, roots)]
    assert_clean_room_path(workspace.output)
    with FileLock(snapshot_root(workspace.root) / "headers.lock"):
        key = _key(workspace, every, sources, skipped, ingest_key)
        folder, known = current_wave(workspace)
        if folder and known.get("key") == key:
            return known, True
        wave_id = _next_wave(workspace)
        folder = create_snapshot(
            workspace.root, wave_id, every, [s for _, s in sources], system_roots=system
        )
        snapshot = load_snapshot(folder)
        content = {
            "schema": HEADERS_SCHEMA,
            "key": key,
            "ingest_key": ingest_key,
            "project": workspace.project.name,
            "wave_id": wave_id,
            "header_roots": [_shown(workspace, root) for root in roots],
            "include_roots": [_shown(workspace, root) for root in every if root not in roots],
            "shared_include_dirs": list(map(str, include_dirs)),
            "header_count": snapshot.header_count,
            "header_tree_sha256": snapshot.header_tree_sha256,
            "pch": [
                {
                    "build_id": entry.build_id,
                    "compiler_id": entry.compiler_profile,
                    "sha256": entry.pch.sha256,
                    "size": entry.pch.size,
                }
                for entry in snapshot.pch
            ],
            "skipped": skipped,
        }
        write_outputs(workspace.output, {"headers.json": content})
    return content, False


def _shown(workspace: Workspace, root: Path) -> str:
    inside = root.is_relative_to(workspace.root)
    return root.relative_to(workspace.root).as_posix() if inside else root.name


def print_headers(content: dict[str, Any], reused: bool) -> None:
    state = "already current" if reused else "frozen"
    print(
        f"headers.json: {content['wave_id']} {state}, {content['header_count']} headers, "
        f"{len(content['pch'])} PCHs"
    )
    for entry in content["skipped"]:
        print(f"  no PCH for {entry['build_id']}: {entry['reason']}")
