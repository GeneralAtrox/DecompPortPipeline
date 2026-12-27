"""Freeze a project's headers and precompiled headers for one wave of work.

A snapshot is a folder `<workspace>/state/snapshots/<wave_id>/`:

- `headers/<root>/...`: a copy of every header, those of the compiler's own folders too
- `pch/<build>/<profile>/`: the PCH and the files that belong to it, such as its PDB
- `snapshot.json`: what all of that has to hash to; written last, so without it nothing counts

All files are read-only and nobody writes to them again: a change of a header makes a new wave.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

from core.cleanroom import assert_clean_room_input, assert_clean_room_path
from core.codec import load_json_file
from core.filelock import FileLock, retry_permission_error, write_json
from core.header_compile import HeaderCompiler, Job, redirect
from core.c_phases import Reading, risky_readings
from core.header_escape import EscapeError, Reach
from core.header_opened import can_tell, refuse_opened
from core.header_sources import frozen_files
from core.ram_brake import RamBrake
from core.snapshot_model import (
    PLAIN_NAME,
    FrozenFile,
    FrozenPch,
    HeaderRoot,
    Snapshot,
    SnapshotError,
)
from core.stamp import hash_file, short_temp_dir, tree_digest, tree_files
from matching.multi_ver import BuildOutcome, CompileError, CompileJob, run_compiler, verify_builds

MANIFEST = "snapshot.json"
_WORKERS = 16  # for files and compilers that only have to be waited for
_read_before: dict[str, tuple[Reading, ...]] = {}  # by a file's hash: waves share most headers
_WRITE_BITS = stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH


@dataclass(frozen=True)
class PchSource:
    """How one build gets its PCH: by compiling it, or from a file that was built before."""

    compiler: HeaderCompiler  # with the flags of a normal compile, `/Yu` and `/Fp` among them
    profile: str
    prebuilt: Path | None = None
    companions: tuple[Path, ...] = ()  # of a prebuilt one

    def __post_init__(self) -> None:
        if not (PLAIN_NAME.fullmatch(self.profile) and PLAIN_NAME.fullmatch(self.compiler.build_id)):
            raise ValueError(f"no folder name: {self.compiler.build_id!r}, {self.profile!r}")


# --- making one -------------------------------------------------------------------------------


def snapshot_root(workspace: str | os.PathLike[str]) -> Path:
    return Path(workspace) / "state" / "snapshots"


def create_snapshot(
    workspace: str | os.PathLike[str], wave_id: str, header_roots: Sequence[Path],
    pch_sources: Sequence[PchSource], *, changed: Mapping[Path, str] | None = None,
    origins: Mapping[Path, str] | None = None, system_roots: Collection[Path] = (),
) -> Path:  # fmt: skip
    """`changed` gives single headers another text, by their path below `header_roots`. `origins`
    names the project's own folders when `header_roots` are copies of them. `system_roots` are
    those of `header_roots` that only the compiler has to read. A PCH may read nothing else."""
    if not PLAIN_NAME.fullmatch(wave_id):
        raise SnapshotError(f"wave_id {wave_id!r} is no plain name")
    roots = [assert_clean_room_input(Path(root).parent, Path(root).name) for root in header_roots]
    for source in pch_sources:
        for path in (source.prebuilt, *source.companions):
            if path is not None:
                assert_clean_room_path(path)
    folder = assert_clean_room_path(snapshot_root(workspace) / wave_id)
    with FileLock(folder.with_name(f"{wave_id}.lock")):
        if (folder / MANIFEST).exists():
            raise SnapshotError(f"wave {wave_id} exists already; a snapshot never changes")
        discard_snapshot(folder)  # what a crashed run may have left
        try:
            kept, hashes, risky = _copy_headers(folder, roots, changed or {}, origins or {}, system_roots)
            loose = _refuse_escapes(folder, kept, risky, pch_sources)
            snapshot = _fill(folder, wave_id, kept, hashes, pch_sources, loose)
            write_json(folder / MANIFEST, snapshot.to_json())
            os.chmod(folder / MANIFEST, 0o444)
        except EscapeError as error:
            discard_snapshot(folder)
            raise SnapshotError(f"{wave_id}: {error}") from error
        except BaseException:
            discard_snapshot(folder)
            raise
    return folder


def _copy_headers(
    folder: Path, roots: Sequence[Path], changed: Mapping[Path, str], origins: Mapping[Path, str],
    system_roots: Collection[Path],
) -> tuple[list[HeaderRoot], dict[str, str], dict[str, tuple[Reading, ...]]]:  # fmt: skip
    """The folders as the snapshot has them, and by its name in it the hash of every file, and what
    a file reads that may be elsewhere."""
    kept: list[HeaderRoot] = []
    copies: dict[Path, Path] = {}
    for root in roots:
        name = root.name if root.name not in (r.name for r in kept) else f"{root.name}-{len(kept)}"
        kept.append(HeaderRoot(name, origins.get(root, str(root)), root in system_roots))
        copies |= {path: folder / "headers" / name / path.relative_to(root) for path in frozen_files(root)}
    if not copies:
        raise SnapshotError(f"no headers below {', '.join(map(str, roots))}")
    for place in {copy.parent for copy in copies.values()}:
        place.mkdir(parents=True, exist_ok=True)

    top = folder / "headers"

    def keep(path: Path) -> tuple[str, str, tuple[Reading, ...]]:
        copy, data = copies[path], path.read_bytes()
        if path in changed:
            data = changed[path].encode("utf-8")
        copy.write_bytes(data)
        os.chmod(copy, 0o444)
        sha = hashlib.sha256(data).hexdigest()
        if sha not in _read_before:
            _read_before[sha] = risky_readings(data)
        return copy.relative_to(top).as_posix(), sha, _read_before[sha]

    RamBrake().admit()
    with ThreadPoolExecutor(_WORKERS) as pool:
        rows = list(pool.map(keep, copies))
    return kept, {name: sha for name, sha, _ in rows}, {name: found for name, _, found in rows if found}


def _refuse_escapes(
    folder: Path, kept: Sequence[HeaderRoot], risky: Mapping[str, tuple[Reading, ...]],
    pch_sources: Sequence[PchSource],
) -> tuple[str, ...]:  # fmt: skip
    """No header may lead out of the snapshot. Returns those that would if a file appeared."""
    copies = {Path(r.origin): folder / "headers" / r.name for r in kept}
    reaches = [Reach.of(redirect(s.compiler, copies), folder, [*copies.values()]) for s in pch_sources]
    reaches = reaches or [Reach(folder, tuple(copies.values()))]
    loose = {
        name
        for reach in reaches
        for name, readings in risky.items()
        if reach.refuse_header(readings, name, folder / "headers" / name)
    }
    return tuple(sorted(loose))


def _fill(
    folder: Path, wave_id: str, kept: Sequence[HeaderRoot], hashes: Mapping[str, str],
    pch_sources: Sequence[PchSource], loose: tuple[str, ...],
) -> Snapshot:  # fmt: skip
    places = {Path(r.origin): folder / "headers" / r.name for r in kept}
    RamBrake().admit()
    with ThreadPoolExecutor(_WORKERS) as pool:
        entries = tuple(pool.map(lambda source: _freeze_pch(folder, source, places), pch_sources))
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    draft = Snapshot(
        "header-snapshot/1", wave_id, "", tuple(kept), len(hashes), tree_digest(hashes),
        entries, created, loose,
    )  # fmt: skip
    return replace(draft, content_id=draft.computed_id())


def _freeze_pch(folder: Path, source: PchSource, places: Mapping[Path, Path]) -> FrozenPch:
    compiler = source.compiler
    if not compiler.pch_header:
        raise SnapshotError(f"the flags of {compiler.build_id} use no PCH (`/Yu`)")
    home = folder / "pch" / compiler.build_id / source.profile
    home.mkdir(parents=True)

    def keep(path: Path) -> FrozenFile:
        copy = home / path.name
        shutil.copyfile(path, copy)
        os.chmod(copy, 0o444)
        name = copy.relative_to(folder).as_posix()
        return FrozenFile(name, hash_file(copy), copy.stat().st_size)

    if source.prebuilt is not None:
        files = [keep(path) for path in (source.prebuilt, *source.companions)]
    else:
        builder = redirect(compiler.pch_builder(), places)
        with short_temp_dir(f"pch {folder} {compiler.build_id} {source.profile}") as temp:
            Reach.of(builder, folder, [*places.values()], temp).refuse_flags()
            text = f'#include "{compiler.pch_header}"\n'
            with ThreadPoolExecutor(1) as side:
                opened = side.submit(_refuse_opened, folder, [*places.values()], builder, text.encode())
                builder.run(text, temp)
                opened.result()
            made = sorted(p for p in temp.iterdir() if p.suffix.lower() in (".pch", ".pdb"))
            made.sort(key=lambda path: path.suffix.lower() != ".pch")
            if not made or made[0].suffix.lower() != ".pch":
                raise CompileError(f"the compiler of {compiler.build_id} wrote no PCH")
            files = [keep(path) for path in made]
    return FrozenPch(
        compiler.build_id, source.profile, files[0], tuple(files[1:]), compiler.pch_header,
        compiler.flags, compiler.toolchain.stamp,
        "compiled" if source.prebuilt is None else "prebuilt",
    )  # fmt: skip


def discard_snapshot(folder: Path) -> None:
    """Delete a snapshot, read-only files and all."""

    def make_writable(function, path, error):
        if not isinstance(error, PermissionError):
            raise error
        os.chmod(path, stat.S_IRWXU)
        function(path)

    if folder.exists():
        retry_permission_error(lambda: shutil.rmtree(folder, onexc=make_writable))


def next_wave_id(wave_id: str) -> str:
    """`wave-009` becomes `wave-010`, and a name without a number gets one."""
    match = re.fullmatch(r"(.*?)(\d+)", wave_id)
    if not match:
        return f"{wave_id}-2"
    return f"{match[1]}{int(match[2]) + 1:0{len(match[2])}d}"


@dataclass(frozen=True)
class SnapshotCheck:
    """True when nothing is wrong."""

    problems: tuple[str, ...]

    def __bool__(self) -> bool:
        return not self.problems


def load_snapshot(folder: str | os.PathLike[str]) -> Snapshot:
    path = Path(folder) / MANIFEST
    if not path.is_file():
        raise SnapshotError(f"no finished snapshot in {folder}")
    return Snapshot.from_json(load_json_file(path))


def _hash_headers(folder: Path, digest: Callable[[Path], str]) -> str:
    """As `hash_tree`; most of the time goes into waiting for files to open."""
    files = list(tree_files(folder))
    RamBrake().admit()
    with ThreadPoolExecutor(_WORKERS) as pool:
        hashes = pool.map(digest, files)
        return tree_digest({p.relative_to(folder).as_posix(): h for p, h in zip(files, hashes)})


def verify_snapshot_intact(folder: str | os.PathLike[str], *, digest=hash_file) -> SnapshotCheck:
    """Compare every file with the manifest by its content; nothing may be added or missing."""
    folder = Path(folder)
    try:
        snapshot = load_snapshot(folder)
    except (SnapshotError, ValueError) as error:
        return SnapshotCheck((str(error),))
    problems = []
    if snapshot.computed_id() != snapshot.content_id:
        problems.append(f"{MANIFEST} was edited: its content id does not fit")
    if folder.name != snapshot.wave_id:
        problems.append(f"the folder {folder.name} holds wave {snapshot.wave_id}")
    known = {MANIFEST}
    for file in (file for entry in snapshot.pch for file in (entry.pch, *entry.companions)):
        known.add(file.path)
        path = folder / file.path
        if not path.is_file():
            problems.append(f"{file.path} is missing")
        elif digest(path) != file.sha256:
            problems.append(f"{file.path} was changed")
    if not (folder / "headers").is_dir() or (
        _hash_headers(folder / "headers", digest) != snapshot.header_tree_sha256
    ):
        problems.append("the headers were changed")
    for path in (path for path in folder.rglob("*") if path.is_file()):
        name = path.relative_to(folder).as_posix()
        if name not in known and not name.startswith("headers/"):
            problems.append(f"{name} does not belong here")
        if path.stat().st_mode & _WRITE_BITS:
            problems.append(f"{name} is writable")
    return SnapshotCheck(tuple(problems))


# --- compiling against one --------------------------------------------------------------------


@dataclass(frozen=True)
class FrozenCompile:
    outcomes: Mapping[str, BuildOutcome]
    invalidated: tuple[str, ...]  # PCHs with other content or another time after the compile
    seconds: float

    @property
    def pch_rebuilds(self) -> int:
        return len(self.invalidated)

    @property
    def verified(self) -> bool:
        """Never for a compile that touched the snapshot."""
        is_done = bool(self.outcomes) and not self.invalidated
        return is_done and all(outcome.verified for outcome in self.outcomes.values())


def frozen_state(folder: Path) -> dict[str, tuple[int, int]]:
    """Size and time of change of every file: what was swapped and put back shows here."""
    return {
        path.relative_to(folder).as_posix(): (path.stat().st_size, path.stat().st_mtime_ns)
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


def assert_intact(folder: Path, when: str, *, digest=hash_file) -> None:
    if problems := verify_snapshot_intact(folder, digest=digest).problems:
        raise SnapshotError(f"{folder.name} is damaged {when}: {'; '.join(problems[:4])}")


def _copies(folder: Path, snapshot: Snapshot) -> list[Path]:
    return [folder / "headers" / root.name for root in snapshot.header_roots]


def _reach(folder: Path, snapshot: Snapshot, job: Job) -> Reach:
    return Reach.of(job, folder, _copies(folder, snapshot))


def _refuse_opened(folder: Path, copies: Sequence[Path], job: Job, source: bytes) -> str:
    """What a real compiler opens has to be in the snapshot. Returns what kept it from the end."""
    try:
        return refuse_opened(job, source, folder, copies) if can_tell(job) else ""
    except CompileError as error:
        return str(error)


def frozen(folder: Path, snapshot: Snapshot, job: Job, build: str | None = None) -> Job:
    """The job with the snapshot's PCH and headers in the place of the project's. `build` is whose PCH
    it takes, if the job itself is named after one of several programs of that build."""
    if any(flag.startswith(("/Yc", "/YX")) for flag in job.flags):
        raise SnapshotError(f"the flags of {job.build_id} would write a PCH")
    entry = snapshot.entry(build or job.build_id, job.toolchain.stamp)
    job = redirect(job, snapshot.places(folder))
    flags = tuple(f"/Fp{folder / entry.pch.path}" if f.startswith("/Fp") else f for f in job.flags)
    companions = {Path(file.path).name.lower(): folder / file.path for file in entry.companions}
    others = [path for path in job.support_files if path.name.lower() not in companions]
    job = replace(job, flags=flags, support_files=(*others, *companions.values()))
    try:
        reach = _reach(folder, snapshot, job)
        reach.refuse_flags()
        for name in snapshot.loose_headers:
            copy = folder / "headers" / name
            reach.refuse_header(risky_readings(copy.read_bytes()), name, copy)
    except EscapeError as error:
        raise SnapshotError(f"{job.build_id}: {error}") from error
    if isinstance(job, CompileJob):
        job = replace(job, header_stamp=f"{snapshot.content_id} {entry.pch.sha256}")
    return job


def compile_against_snapshot(
    folder: str | os.PathLike[str], source: bytes, jobs: Sequence[CompileJob], *,
    workers: int = 8, compiler: Callable[..., Path] = run_compiler,
) -> FrozenCompile:  # fmt: skip
    """Compile and verify `source` for all builds at once. The project's own headers and PCHs are
    not read. The snapshot has to be what its manifest says, before and after: with a PCH or a
    header that was swapped there is no verdict, but a `SnapshotError`."""
    folder = Path(folder).absolute()
    before = frozen_state(folder)
    assert_intact(folder, "before the compile")
    snapshot = load_snapshot(folder)
    ready = [frozen(folder, snapshot, job) for job in jobs]
    try:
        for job in ready:
            _reach(folder, snapshot, job).refuse_source(source)
    except EscapeError as error:
        raise SnapshotError(str(error)) from error
    # What the compilers say they open is compared beside the compile: it takes about as long.
    copies, started = _copies(folder, snapshot), time.perf_counter()
    with ThreadPoolExecutor(max(1, len(ready))) as pool:
        opened = [pool.submit(_refuse_opened, folder, copies, job, source) for job in ready]
        outcomes = verify_builds(source, ready, workers=workers, compiler=compiler)
        seconds = time.perf_counter() - started
        try:
            stopped = {job.build_id: found.result() for job, found in zip(ready, opened)}
        except EscapeError as error:
            raise SnapshotError(str(error)) from error
    for build, why in stopped.items():
        if why and outcomes[build].error is None:
            raise SnapshotError(f"{build} compiles, but does not tell what it reads: {why}")
    assert_intact(folder, "after the compile")
    after = frozen_state(folder)
    changed = sorted(n for n in before.keys() | after.keys() if before.get(n) != after.get(n))
    return FrozenCompile(outcomes, tuple(changed), seconds)
