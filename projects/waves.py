"""A finished wave of a real project, ready for Mode A's gate: what the project had at the commit
that the wave started from, as its repository says. Git is only read.

A unit that configure.py calls `Matching` for the first time goes into the linked program with all that its files hold.
So these files, the unit's header among them, are judged as a whole, whatever of them the wave wrote itself."""
from __future__ import annotations

import ast
import os
import re
import subprocess
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from core.worker.sandbox_exec import SandboxExec
from core.cleanroom import assert_clean_room_path
from core.schema import FastVerifyResult, matching_prefix
from core.stamp import short_temp_dir
from modes.mode_a.lint import HEADERS, SOURCES, LintPolicy, UnitManifest
from modes.mode_a.linked import LinkedWave, LinkStep, LinterHook, Matched
from projects.base import AdapterError
from projects.dtk.files import configured_units

CONFIGURE = "configure.py"
_TIMEOUT_S = 60.0
_MATCHING = re.compile(r"Matching(?:For)?\b")  # `Matching`, and what other projects write for some versions alone


@dataclass(frozen=True)
class WaveClaim:
    """What the host knows of a wave, see `LinkedWave` for each field. `base` is the commit that it
    started from, or None for a project without a repository: then its files are judged as a whole."""

    base: str | None
    files: Mapping[str, str]
    functions: Matched
    objects: Mapping[tuple[str, str], FastVerifyResult]
    steps: tuple[LinkStep, ...]
    matched_before: Matched
    items_before: Matched = field(default_factory=dict)


def _git(root: Path, *arguments: str, given: bytes = b"") -> bytes:
    env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1"}
    try:
        done = SandboxExec.run(
            ["git", "-c", "core.fsmonitor=false", *arguments], cwd=root, env=env, input=given,
            capture_output=True, timeout=_TIMEOUT_S,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as error:
        raise AdapterError(f"git: {error}") from error
    if done.returncode:
        text = done.stderr.decode("utf-8", "replace").strip()
        raise AdapterError(f"git {arguments[0]}: {text[-300:] or f'exit code {done.returncode}'}")
    return done.stdout


def commit_of(root: Path, base: str) -> str:
    """The full id of a commit that the project's present state came from."""
    found = _git(root, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}")
    commit = found.decode("ascii").strip()
    _git(root, "merge-base", "--is-ancestor", commit, "HEAD")
    return commit


def texts_at(root: Path, commit: str, paths: Iterable[str]) -> dict[str, str]:
    """{path: text} in that commit. A file that it does not have is left out."""
    wanted = list(dict.fromkeys(paths))
    for path in wanted:
        plain = PurePosixPath(path.replace("\\", "/"))
        if plain.is_absolute() or ".." in plain.parts or ":" in path or "\n" in path:
            raise AdapterError(f"{path!r} is not a path inside the project")
    asked = "".join(f"{commit}:./{path.replace(chr(92), '/')}\n" for path in wanted)
    data, at, found = _git(root, "cat-file", "--batch", given=asked.encode()), 0, {}
    for path in wanted:
        end = data.index(b"\n", at)
        head, at = data[at:end], end + 1
        if head.endswith(b" missing"):
            continue
        _, kind, size = head.rsplit(b" ", 2)
        if kind == b"blob":
            found[path] = data[at : at + int(size)].decode("utf-8", "replace")
        at += int(size) + 1
    return found


def _sources(listed: bytes) -> list[str]:
    names = listed.decode("utf-8", "replace").split("\0")
    return [name for name in names if PurePosixPath(name).suffix.lower() in SOURCES]


def sources_at(root: Path, commit: str) -> list[str]:
    """Every source and header that the project had."""
    return _sources(_git(root, "ls-tree", "-r", "-z", "--name-only", commit))


def source_spellings(root: Path, ref: str | None) -> dict[str, str]:
    """Git's spelling of each source and header. A working tree can also have staged and untracked additions."""
    names = sources_at(root, ref or "HEAD")
    if ref is None:
        names.extend(_sources(_git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")))
    return {name.casefold(): name for name in names}


def canonical_paths(paths: Iterable[str], spellings: Mapping[str, str]) -> list[str]:
    """One path per file, even when a unit, its header and the caller disagree about case."""
    unique = {}
    for path in paths:
        key = path.replace("\\", "/").casefold()
        unique.setdefault(key, spellings.get(key, path))
    return list(unique.values())


def matching_units(configure: str) -> frozenset[str]:
    """The sources, below `src`, that the text of a configure.py calls `Matching`. A script without units has none."""
    try:
        ast.parse(configure)
    except (SyntaxError, ValueError) as error:
        raise AdapterError(f"{CONFIGURE} does not parse: {error}") from None
    with short_temp_dir(f"dp-units:{configure}") as folder:
        (folder / CONFIGURE).write_text(configure, encoding="utf-8", newline="\n")
        try:
            units = configured_units(folder)
        except AdapterError:
            return frozenset()
    return frozenset(unit.name for unit in units if unit.is_source and _MATCHING.match(unit.state))


def newly_matching(before: str, after: str) -> tuple[str, ...]:
    """The units that `after` calls `Matching` and `before` does not: it called them something else, or had none."""
    return () if before == after else tuple(sorted(matching_units(after) - matching_units(before)))


def files_of_unit(unit: str) -> tuple[str, ...]:
    """Candidate paths only. Resolve against Git before reading, as a header can differ in case."""
    path = PurePosixPath("src", unit)
    return (path.as_posix(), *(path.with_suffix(suffix).as_posix() for suffix in sorted(HEADERS)))


def _linked_now(root: Path, commit: str, vendored: Sequence[str]) -> dict[str, str]:
    """The files, as they stand, of the units that the project newly calls matching since that commit."""
    script = root / CONFIGURE
    if not script.is_file():
        return {}
    old = texts_at(root, commit, [CONFIGURE]).get(CONFIGURE, "")
    units = newly_matching(old, script.read_text(encoding="utf-8", errors="replace"))
    candidates = [path for unit in units if matching_prefix(vendored, unit) is None for path in files_of_unit(unit)]
    paths = canonical_paths(candidates, source_spellings(root, None)) if candidates else []
    return {path: (root / path).read_text(encoding="utf-8", errors="replace") for path in paths if (root / path).is_file()}


def open_wave(
    root: Path, claim: WaveClaim, versions: tuple[str, ...], policy: LintPolicy,
    hooks_since: Callable[[str, Sequence[str]], tuple[LinterHook, ...]] | None = None, vendored: Sequence[str] = (),
) -> LinkedWave:  # fmt: skip
    """The wave with the texts, and the list of files, of the commit before it. `hooks_since` gives
    the project's own checks for that commit and the files. Files of a unit that is newly called matching are in the wave
    without their old text, so that nothing in them passes for old, but for the units
    below the `vendored` folders, which nobody here wrote."""
    root = assert_clean_room_path(root)
    given = {}
    for path, text in claim.files.items():
        first = given.setdefault(path.replace("\\", "/").casefold(), path)
        if claim.files[first] != text:
            raise AdapterError(f"conflicting texts for {first} and {path}")
    files = {path: claim.files[path] for path in given.values()}
    before, present, hooks = {}, [], ()
    if claim.base is not None:
        commit = commit_of(root, claim.base)
        before, present = texts_at(root, commit, files), sources_at(root, commit)
        if hooks_since is not None:
            hooks = hooks_since(commit, tuple(files))
        if linked := _linked_now(root, commit, vendored):
            whole = {path.casefold(): path for path in linked}
            files = {**linked, **{whole.get(key, path): files[path] for key, path in given.items()}}
            before = {path: text for path, text in before.items() if path.replace("\\", "/").casefold() not in whole}
    return LinkedWave(
        root, versions, files, UnitManifest.read(root, present), claim.functions, claim.objects,
        claim.steps, claim.matched_before, policy, hooks, before, claim.items_before,
    )  # fmt: skip
