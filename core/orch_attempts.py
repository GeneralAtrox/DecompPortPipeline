"""What earlier waves tried on a function that is still open, so that the next one goes on from there.

`state/attempts.jsonl` has one line for each wave that ended without a match: hashes, numbers and what
the verifier said, never a word of a worker. `state/best/<safe id>.cpp` is the closest source so far.
Neither is believed. The source is used only if its hash is the one in the log and the function's
policy lets it through, and it is compiled again before anything is compared with it. Nothing of a
wave that ended in tampering is kept, and no verdict is written to the memo from here.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from core.cleanroom import CleanRoomViolation
from core.codec import Record, loads_json, require
from core.filelock import FileLock, atomic_write_bytes, lock_path_for, retry_permission_error
from core.orch_loop import Match
from core.orch_types import Candidate, FunctionTask, Hooks, Outcome
from core.sandbox import clip_detail, run_check
from core.sandbox_guard import MAX_WORK_BYTES, source_doubt, source_escape
from core.sealed_text import TamperError
from core.stamp import slug

MAX_STORED_DETAIL = 2000  # characters
_SHA256 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class AttemptRecord(Record):
    """`best_source_sha256` is empty if the wave had no source worth keeping. `tried_sha256s` are
    sources that were compiled and did not match. That holds only under the same `check_scope`,
    which stands for all that decides such a verdict; it is empty where that is not known.
    `is_transient` says that a compiler gave no answer, so that this wave replaces no source."""

    fn_id: str
    header_wave_id: str
    outcome: Outcome
    best_ratio: float
    timestamp_utc: str
    best_source_sha256: str = ""
    tried_sha256s: tuple[str, ...] = ()
    check_scope: str = ""
    detail: str = ""
    is_transient: bool = False
    attempts: int = 0
    output_tokens: int = 0

    def __post_init__(self) -> None:
        hashes = [*self.tried_sha256s, *filter(None, [self.best_source_sha256])]
        require(all(map(_SHA256.fullmatch, hashes)), "a hash is not a SHA-256")
        require(0.0 <= self.best_ratio <= 1.0, "best_ratio must be within 0..1")


@dataclass(frozen=True)
class PriorBest:
    source: bytes
    record: AttemptRecord


@dataclass(frozen=True)
class Resume:
    """Where a function goes on: `start` with this wave's own check of it, and the sources that need
    no second compile. `unchecked` is a record whose source the host could not check this time."""

    start: Candidate | None = None
    dead_ends: frozenset[bytes] = frozenset()
    unchecked: AttemptRecord | None = None


def refusal(source: bytes, task: FunctionTask) -> str | None:
    """Why a source may not be compiled for the function, or None."""
    if len(source) > MAX_WORK_BYTES:
        return f"it is over {MAX_WORK_BYTES} bytes"
    return source_escape(source) or source_doubt(source, task.policy)


def check_scope(task: FunctionTask, hooks: Hooks) -> str:
    """A hash of the headers, the policy and, by the verdict keys of an empty source, the compilers,
    flags, targets and verifier. Empty if the headers have no ID or the keys can't be had: a failure
    is then not known to hold any longer."""
    if not task.header_wave_id:
        return ""
    try:
        keys = hooks.verdict_keys(task, b"") if hooks.verdict_keys else {}
    except (OSError, ValueError, RuntimeError):  # a header that changed is a TamperError, an OSError
        return ""
    facts = [task.header_wave_id, task.policy.stamp, sorted(task.missing_builds), sorted(keys.items())]
    return hashlib.sha256(json.dumps(facts).encode("ascii")).hexdigest()


class AttemptLedger:
    def __init__(self, workspace: str | os.PathLike[str]) -> None:
        state = Path(workspace).absolute() / "state"
        self.log, self.folder = state / "attempts.jsonl", state / "best"

    def path_of(self, fn_id: str) -> Path:
        """Where the function's best source is kept: always a plain name directly in `state/best`."""
        path = self.folder / f"{slug(fn_id)}.cpp"
        wanted = self.folder.parent.resolve() / self.folder.name / path.name
        if os.path.normcase(path.resolve()) != os.path.normcase(wanted):  # a link is in the way
            raise PermissionError(f"{path} leads out of {self.folder}")
        return path

    def history(self, fn_id: str) -> list[AttemptRecord]:
        """The function's records, oldest first. A line that can't be read tells nothing."""
        try:
            lines = retry_permission_error(self.log.read_bytes).splitlines()
        except OSError:  # there is none, or it can't be read: then nothing is taken over
            return []
        needle = json.dumps(fn_id).encode("ascii")
        return [one for one in self._records(lines, needle) if one.fn_id == fn_id]

    @staticmethod
    def _records(lines: list[bytes], needle: bytes) -> Iterator[AttemptRecord]:
        for line in lines:
            if needle not in line:
                continue
            try:
                record = AttemptRecord.from_json(loads_json(line))
            except (ValueError, RecursionError):
                continue
            if record.outcome != "TAMPER":
                yield record

    def load_best(self, task: FunctionTask) -> PriorBest | None:
        """The source of the newest record that has one, or None if the file is gone, is not that
        source or may not be compiled for this task."""
        kept = [one for one in self.history(task.fn_id) if one.best_source_sha256]
        if not kept:
            return None
        try:
            with open(self.path_of(task.fn_id), "rb") as handle:
                source = handle.read(MAX_WORK_BYTES + 1)
        except (OSError, ValueError):
            return None
        if hashlib.sha256(source).hexdigest() != kept[-1].best_source_sha256:
            return None
        return None if refusal(source, task) else PriorBest(source, kept[-1])

    def resume(self, task: FunctionTask, hooks: Hooks) -> Resume:
        """The earlier best source with what `hooks.check` says of it now. The ratio in the log
        decides nothing."""
        prior = self.load_best(task)
        if prior is None:  # nor do its dead ends hold: they were only worse than that source
            return Resume()
        try:
            check = run_check(lambda data: hooks.check(task, data), prior.source)
        except (TamperError, CleanRoomViolation):
            raise
        except (OSError, subprocess.SubprocessError):
            return Resume(unchecked=prior.record)
        if check.is_transient:
            return Resume(unchecked=prior.record)
        start = Candidate(prior.source, check)
        return Resume(start, self._dead_ends(task, check_scope(task, hooks), check.match_ratio))

    def _dead_ends(self, task: FunctionTask, scope: str, ratio: float) -> frozenset[bytes]:
        """What failed under exactly the present headers, compilers and rules. If the best source
        does worse than was noted there, something else has changed, and nothing of it holds."""
        same = [one for one in self.history(task.fn_id) if scope and one.check_scope == scope]
        if any(one.best_source_sha256 and one.best_ratio > ratio + 1e-9 for one in same):
            return frozenset()
        return frozenset(bytes.fromhex(digest) for one in same for digest in one.tried_sha256s)

    def save(
        self, task: FunctionTask, match: Match, hooks: Hooks, unchecked: AttemptRecord | None = None
    ) -> AttemptRecord | None:
        """Note a wave that ended without a match, and its best source. An earlier source that this
        wave could not check stays, unless this one's is closer than that ever was."""
        entry, check, source = match.entry, match.best_check, match.best_source
        if entry.outcome == "TAMPER" or entry.is_match or check is None:
            return None
        is_transient = check.is_transient or (
            unchecked is not None and check.match_ratio <= unchecked.best_ratio
        )
        is_kept = not is_transient and check.match_ratio > 0.0 and refusal(source, task) is None
        # Taken after the wave: headers that changed since it began leave no scope, so no dead ends.
        scope = check_scope(task, hooks)
        record = AttemptRecord(
            task.fn_id, task.header_wave_id, entry.outcome, check.match_ratio,
            datetime.now(UTC).isoformat(timespec="seconds"),
            hashlib.sha256(source).hexdigest() if is_kept else "",
            tuple(sorted(set(match.tried))) if scope else (), scope,
            clip_detail(check.detail, MAX_STORED_DETAIL), is_transient,
            entry.attempts, entry.output_tokens,
        )  # fmt: skip
        path = self.path_of(task.fn_id)
        with FileLock(lock_path_for(self.log)):
            if is_kept:
                atomic_write_bytes(path, source)
            self._append(record)
        return record

    def _append(self, record: AttemptRecord) -> None:
        line = json.dumps(record.to_json(), sort_keys=True, separators=(",", ":"), allow_nan=False)
        self.log.parent.mkdir(parents=True, exist_ok=True)
        with open(self.log, "ab+") as handle:
            if handle.tell():
                handle.seek(-1, os.SEEK_END)
                if handle.read(1) != b"\n":  # a writer that was stopped in the middle of a line
                    line = f"\n{line}"
            handle.write(f"{line}\n".encode("ascii"))
