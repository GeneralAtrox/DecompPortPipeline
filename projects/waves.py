"""A finished wave of a real project, ready for Mode A's gate: what the project had at the commit
that the wave started from, as its repository says. Git is only read."""
from __future__ import annotations

import os
import subprocess
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from core.sandbox_exec import SandboxExec
from core.cleanroom import assert_clean_room_path
from core.schema import FastVerifyResult
from modes.mode_a_lint import SOURCES, LintPolicy, UnitManifest
from modes.mode_a_linked import LinkedWave, LinkStep, LinterHook, Matched
from projects.base import AdapterError

_TIMEOUT_S = 60.0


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
        head, _, _ = data[at:].partition(b"\n")
        at += len(head) + 1
        if head.endswith(b" missing"):
            continue
        _, kind, size = head.rsplit(b" ", 2)
        if kind == b"blob":
            found[path] = data[at : at + int(size)].decode("utf-8", "replace")
        at += int(size) + 1
    return found


def sources_at(root: Path, commit: str) -> list[str]:
    """Every source and header that the project had."""
    listed = _git(root, "ls-tree", "-r", "-z", "--name-only", commit).decode("utf-8", "replace")
    return [name for name in listed.split("\0") if PurePosixPath(name).suffix.lower() in SOURCES]


def open_wave(
    root: Path, claim: WaveClaim, versions: tuple[str, ...], policy: LintPolicy,
    hooks_since: Callable[[str, Sequence[str]], tuple[LinterHook, ...]] | None = None,
) -> LinkedWave:  # fmt: skip
    """The wave with the texts, and the list of files, of the commit before it. `hooks_since` gives
    the project's own checks for that commit and the files."""
    root = assert_clean_room_path(root)
    before, present, hooks = {}, [], ()
    if claim.base is not None:
        commit = commit_of(root, claim.base)
        before, present = texts_at(root, commit, claim.files), sources_at(root, commit)
        if hooks_since is not None:
            hooks = hooks_since(commit, tuple(claim.files))
    return LinkedWave(
        root, versions, claim.files, UnitManifest.read(root, present), claim.functions, claim.objects,
        claim.steps, claim.matched_before, policy, hooks, before, claim.items_before,
    )  # fmt: skip
