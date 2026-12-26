"""The headers that a wave's compiles read: each frozen copy, or the hash of what is read live.

Every folder that the flags name counts, whether or not the project calls it one of its
`header_roots`, and so does a file that they name. Each gets its full path first, so that a snapshot
can take its place. What is still read live is part of the verdict's key, and is hashed again before
a match is believed.
"""
from __future__ import annotations

import dataclasses
import os
import re
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path

from core.cleanroom import assert_clean_room_path
from core.codec import SchemaError, require
from core.header_compile import redirect
from core.header_escape import absolute_folders, include_folders
from core.header_snapshot import assert_intact, frozen, load_snapshot
from core.onboard import Workspace
from core.onboard_headers import compile_flags, header_roots, outermost, refuse_whole_workspace
from core.schema import BuildSpec
from core.sealed_text import TamperError
from core.snapshot_model import SnapshotError
from core.stamp import hash_file, hash_tree
from matching.multi_ver import CompileJob, Toolchain

Hashed = tuple[tuple[Path, str], ...]  # files and folders with what they hash to
_FILE = re.compile(r"(?:[-/](?:FI|Fp)|-(?:include|prefix)(?![\w-]))[ =]*(.*)", re.DOTALL)
ABSENT = "absent"


def _named_files(flags: Iterable[str]) -> Iterator[str]:
    """The headers and the PCH that flags name."""
    is_next = False
    for flag in flags:
        match = None if is_next else _FILE.fullmatch(flag)
        text = flag if is_next else match[1] if match else ""
        is_next = bool(match) and not text
        if text := text.strip(" \"'"):
            yield text


def digest_of(path: Path) -> str:
    """The hash of a file or a folder; one that is not there may not appear later either."""
    if path.is_dir():
        return hash_tree(path)
    return hash_file(path) if path.exists() else ABSENT


def assert_unchanged(headers: Hashed, snapshot: Path | None) -> None:
    """Headers that changed since the wave began prove nothing."""
    for path, digest in headers:
        try:
            found = digest_of(path)
        except (OSError, ValueError) as error:
            raise TamperError(f"the headers under {path} cannot be read: {error}") from error
        if found != digest:
            raise TamperError(f"the headers under {path} changed during the wave")
    if snapshot:
        try:
            assert_intact(snapshot, "during the wave")
        except SnapshotError as error:
            raise TamperError(str(error)) from error


class WaveHeaders:
    """Seals the jobs of one wave: in the frozen wave `snapshot` if one is given, else live."""

    def __init__(self, workspace: Workspace, snapshot: Path | None) -> None:
        self._workspace, self._snapshot = workspace, snapshot
        self._frozen = load_snapshot(snapshot) if snapshot else None
        self._digests: dict[Path, str] = {}
        self._own: list[Path] = []
        if not snapshot:
            try:
                self._own = header_roots(workspace)
            except SchemaError:  # `type_roots` has warned of it
                pass

    def flags_of(self, build: BuildSpec, toolchain: Toolchain) -> tuple[str, ...]:
        """The build's flags, and with a frozen PCH by this compiler those that read it. What `/Zi`
        writes goes to the temp folder, where the PDB that belongs to the PCH is copied to."""
        flags, pdb = build.base_cflags, "work.pdb"
        for entry in self._frozen.pch if self._frozen and build.pch else ():
            if (entry.build_id, entry.compiler_stamp) == (build.id, toolchain.stamp):
                flags = compile_flags(self._workspace, build, header_roots(self._workspace))
                require(
                    flags == entry.cflags,
                    f"{self._frozen.wave_id} was frozen with other flags of {build.id}: "
                    "run `dp.py onboard --until headers` again",
                )
                pdb = next((Path(file.path).name for file in entry.companions), pdb)
        if {"/Zi", "/ZI"} & set(flags) and not any(flag.startswith("/Fd") for flag in flags):
            flags = (*flags, rf"/Fd{{tmp}}\{pdb}")
        return flags

    def _live(self, flags: Sequence[str]) -> list[Path]:
        """What the compiler can still read outside the snapshot."""
        found = list(self._own)
        for text in (*include_folders(flags), *_named_files(flags)):
            if "{" in text:  # the folder of the compile
                continue
            path = assert_clean_room_path(self._workspace.root / text)
            if self._snapshot and path.is_relative_to(self._snapshot):
                continue
            refuse_whole_workspace(self._workspace, path, f"the flag for {text!r}")
            found.append(path)
        return outermost(list(dict.fromkeys(found)))

    def seal(self, job: CompileJob, stamp: str, build: str) -> tuple[CompileJob, Hashed]:
        """The job of a `build` as it is compiled, its key covering all that it reads and `stamp`,
        and what has to stay as it is on the disk."""
        job = dataclasses.replace(job, flags=absolute_folders(job.flags, self._workspace.root))
        stamps = []
        if self._frozen:
            if any(flag.startswith("/Fp") for flag in job.flags):
                job = frozen(self._snapshot, self._frozen, job, build)
            else:
                job = redirect(job, self._frozen.places(self._snapshot))
            stamps.append(self._frozen.content_id)
        live = self._live(job.flags)
        for path in live:
            if path not in self._digests:
                self._digests[path] = digest_of(path)
        hashed = tuple((path, self._digests[path]) for path in live)
        stamps += [digest for _, digest in hashed]
        content = " ".join(stamps) or "no headers"
        return dataclasses.replace(job, header_stamp=f"{content} {stamp}"), hashed

    def folders(self, hashed: Hashed) -> tuple[Path, ...]:
        """Where a compile may read headers from."""
        copies = [self._snapshot / "headers"] if self._snapshot else []
        return (*copies, *(path for path, _ in hashed))
