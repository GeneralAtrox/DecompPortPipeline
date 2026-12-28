"""The sources that matched: kept in the workspace, and used again in the next wave.

A match is worth nothing without the text that made it, so the source is written before the verdict
is remembered and before the ledger names it. The next wave starts from there. If the memo still has
a PASS of every build for that source, nothing is compiled; if a header or a compiler changed, the
source is compiled again. Only a source that no longer matches, or is gone, loses its entry: a
compiler that ran too long or could not start has not said anything against it.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from core.cleanroom import CleanRoomViolation
from core.filelock import atomic_write_bytes
from core.wave.orch_types import Candidate, FunctionTask, Hooks, LedgerEntry
from core.worker.sandbox import CheckResult, run_check
from core.worker.sealed_text import TamperError
from core.stamp import slug
from core.wave.verdict_memo import VerdictMemo, builds_of
from matching.multi_ver import CompilerUnavailable


class RetryLater(RuntimeError):
    """The host could not check an earlier match. It stands in the ledger as it was, and the next
    wave tries again."""


MATCHED_DIR = Path(".work", "wave", "matched")


@dataclass(frozen=True)
class Reuse:
    """`entry` stands if it is set. Otherwise the source was compiled, and `refuted` says that it
    does not match any more; it may still be the best `start`."""

    entry: LedgerEntry | None = None
    start: Candidate | None = None
    refuted: bool = False


class MatchedSources:
    def __init__(
        self, workspace: str | os.PathLike[str], folder: str | os.PathLike[str] | None = None
    ) -> None:
        self.workspace = Path(workspace).absolute()
        self.folder = self.workspace / (folder or MATCHED_DIR)

    def save(self, fn_id: str, source: bytes) -> tuple[str, str]:
        """Write the source in one step; its path, from the workspace if it is in there, and its
        hash."""
        path = self.folder / f"{slug(fn_id)}.cpp"
        atomic_write_bytes(path, source)
        is_inside = path.is_relative_to(self.workspace)
        shown = path.relative_to(self.workspace) if is_inside else path
        return shown.as_posix(), hashlib.sha256(source).hexdigest()

    def load(self, entry: LedgerEntry) -> bytes | None:
        """The source that the entry names, or None if it is gone or is not what was saved."""
        if not entry.matched_source_path or not entry.source_sha256:
            return None
        try:
            source = (self.workspace / entry.matched_source_path).read_bytes()
        except (FileNotFoundError, NotADirectoryError):  # any other error says nothing of it
            return None
        return source if hashlib.sha256(source).hexdigest() == entry.source_sha256 else None


def keys_of(check: CheckResult) -> dict[str, str]:
    """The verdict key of each build that a match was seen in."""
    keys = [key for key, _ in check.memo_entries]
    names = check.builds if len(check.builds) == len(keys) else [str(i) for i in range(len(keys))]
    return dict(zip(names, keys))


def stamped(task: FunctionTask, entry: LedgerEntry) -> LedgerEntry:
    """The match with the headers and the policy that its verdict keys stand for."""
    return replace(entry, header_wave_id=task.header_wave_id, **task.policy.to_json())


def try_again(
    task: FunctionTask, entry: LedgerEntry, source: bytes, hooks: Hooks, memo: VerdictMemo
) -> Reuse:
    """Whether a source that matched before still does, asked of the memo first. `RetryLater` if
    nothing could tell."""
    try:
        return _asked_again(task, entry, source, hooks, memo)
    except (TamperError, CleanRoomViolation):
        raise
    except (OSError, subprocess.SubprocessError, CompilerUnavailable) as error:
        raise RetryLater(f"{type(error).__name__}: {error}") from error


def _asked_again(
    task: FunctionTask, entry: LedgerEntry, source: bytes, hooks: Hooks, memo: VerdictMemo
) -> Reuse:
    keys: Mapping[str, str] = hooks.verdict_keys(task, source) if hooks.verdict_keys else {}
    # Another build's PASS under the same key is none of this one, and the audit would refuse it.
    if keys and all(build in builds_of(memo.lookup(key)) for build, key in keys.items()):
        closed = tuple(sorted({*keys, *task.twin_builds}))
        return Reuse(stamped(task, replace(entry, closed_builds=closed, verdict_keys=dict(keys))))
    check = run_check(lambda data: hooks.check(task, data), source)
    if check.is_transient:
        raise RetryLater(check.detail)
    if not check.verified:
        return Reuse(start=Candidate(source, check), refuted=True)
    for key, result in check.memo_entries:
        memo.record(key, result)
    closed = tuple(sorted({*check.builds, *task.twin_builds}))
    return Reuse(stamped(task, replace(entry, closed_builds=closed, verdict_keys=keys_of(check))))
