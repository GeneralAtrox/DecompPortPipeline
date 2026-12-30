"""What earlier waves tried on a function that is still open, so that the next one goes on from there.

`state/attempts.jsonl` has one line for each wave that ended without a match: hashes, numbers and what
the verifier said, never a word of a worker. `state/best/<safe id>.cpp` is the closest source so far
under the strict policy, and `<safe id>.<policy>.cpp` that under another one: neither replaces the other.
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
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import get_args, get_type_hints

from core.cleanroom import CleanRoomViolation
from core.codec import Record, loads_json, require
from core.headers.requests import list_requests
from core.filelock import FileLock, atomic_write_bytes, lock_path_for, retry_permission_error
from core.wave.orch_loop import Match, SixDState
from core.wave.orch_types import Candidate, FunctionTask, Hooks, Outcome
from core.worker.sandbox import CheckResult, run_check
from core.worker.sandbox_guard import MAX_WORK_BYTES, source_doubt, source_escape
from core.worker.sealed_text import TamperError
from core.stamp import slug
from matching.mismatch import MismatchClass
from modes.mode_a.lint_steers import has_match_only_steer

_SHA256 = re.compile(r"[0-9a-f]{64}")
_AFTER_6D = ("UNMATCHED", "MODE_B_CAPPED")  # any other outcome of an open function came before its end


@dataclass(frozen=True)
class AttemptRecord(Record):
    """`best_source_sha256` is empty if the wave had no source worth keeping. `tried_sha256s` are
    sources that were compiled and did not match. That holds only under the same `check_scope`,
    which stands for all that decides such a verdict; it is empty where that is not known.
    `is_transient` says that a compiler gave no answer, so that this wave replaces no source.
    `policy` is what the source was allowed, and empty for the strict one."""

    fn_id: str
    header_wave_id: str
    outcome: Outcome
    best_ratio: float
    timestamp_utc: str
    best_source_sha256: str = ""
    tried_sha256s: tuple[str, ...] = ()
    check_scope: str = ""
    detail: str = ""  # read legacy records, never persist compiler echoes of worker text
    is_transient: bool = False
    attempts: int = 0
    output_tokens: int = 0
    policy: str = ""
    mismatch_class: MismatchClass | None = None
    sem_excess: int = 0
    exhausted_6c_scope: str = ""
    tie_window_blocked: bool = False
    context_hash: str = ""

    def __post_init__(self) -> None:
        hashes = [*self.tried_sha256s, *filter(None, [self.best_source_sha256, self.context_hash])]
        require(all(map(_SHA256.fullmatch, hashes)), "a hash is not a SHA-256")
        require(0.0 <= self.best_ratio <= 1.0, "best_ratio must be within 0..1")


@dataclass(frozen=True)
class Resume:
    """Where a function goes on: `start` with this wave's own check of it, and the sources that need
    no second compile. `exhausted_6d` says that 6D had this very source under what is still the same.
    `unchecked` is a record whose source the host could not check this time."""

    start: Candidate | None = None
    dead_ends: frozenset[bytes] = frozenset()
    unchecked: AttemptRecord | None = None
    exhausted_6d: SixDState = False
    exhausted_6c: bool = False
    tie_window_blocked: bool = False

    def or_from(self, other: Candidate | None) -> Resume:
        """The same from `other`, if that comes closer."""
        if other is None or self.start is not None and not _is_closer(other, self.start):
            return self
        return replace(self, start=other, exhausted_6d=False, exhausted_6c=self.tie_window_blocked)


def _is_closer(one: Candidate, than: Candidate) -> bool:
    ours, theirs = one.check, than.check
    return (ours.verified, ours.match_ratio) > (theirs.verified, theirs.match_ratio)


def refusal(source: bytes, task: FunctionTask) -> str | None:
    """Why a source may not be compiled for the function, or None."""
    if len(source) > MAX_WORK_BYTES:
        return f"it is over {MAX_WORK_BYTES} bytes"
    return source_escape(source) or source_doubt(source, task.policy)


def _seed_allowed(source: bytes, task: FunctionTask) -> bool:
    return refusal(source, task) is None and not has_match_only_steer("", source.decode("utf-8", "replace"))


def _technique(scope: str, task: FunctionTask) -> str:
    if not scope or not task.technique_stamp:
        return ""
    return hashlib.sha256(f"{scope} {task.technique_stamp}".encode()).hexdigest()


def check_scope(task: FunctionTask, hooks: Hooks) -> str:
    """A hash of the headers, the policy and, by the verdict keys of an empty source, the compilers,
    flags, targets and verifier. Empty if the headers have no ID or the keys can't be had: a failure
    is then not known to hold any longer."""
    if not task.header_wave_id:
        return ""
    try:
        if hooks.scope_keys:
            keys = hooks.scope_keys(task)
        else:
            keys = hooks.verdict_keys(task, b"") if hooks.verdict_keys else {}
    except (OSError, ValueError, RuntimeError):  # a header that changed is a TamperError, an OSError
        return ""
    facts = [task.header_wave_id, task.policy.stamp, sorted(task.missing_builds), sorted(keys.items())]
    return hashlib.sha256(json.dumps(facts).encode("ascii")).hexdigest()


def _context_hash(task: FunctionTask, hooks: Hooks) -> str:
    return hashlib.sha256(hooks.prepare(task).lean_context.encode("utf-8")).hexdigest()


class AttemptLedger:
    def __init__(self, workspace: str | os.PathLike[str]) -> None:
        self.workspace = Path(workspace).absolute()
        self.log = self.workspace / "state" / "attempts.jsonl"
        self.folder = self.workspace / "state" / "best"
        self._index: dict[str, list[AttemptRecord]] | None = None
        self._provisional: list[bytes] = []  # lines whose headers are not confirmed yet

    @contextmanager
    def wave(self, hooks: Hooks) -> Iterator[None]:
        """Around the functions of one wave. If the headers turn out to have changed in it, what it
        noted as failed is taken back."""
        self._provisional = []
        index: dict[str, list[AttemptRecord]] = {}
        for record in self._records():
            index.setdefault(record.fn_id, []).append(record)
        self._index = index
        try:
            yield
        finally:
            self._index = None
            lines, self._provisional = self._provisional, []
            try:
                if hooks.confirm_headers:
                    hooks.confirm_headers()
            except (OSError, ValueError, RuntimeError):  # as in `check_scope`
                try:
                    self._take_back(lines)
                except OSError as error:
                    warnings.warn(f"{self.log}: old failures may be wrong: {error}", stacklevel=3)

    def _direct(self, path: Path) -> Path:
        """`path` if no link leads from the workspace to anywhere else on the way to it."""
        wanted = self.workspace.resolve() / path.relative_to(self.workspace)
        if os.path.normcase(path.resolve()) != os.path.normcase(wanted):
            raise PermissionError(f"{path} leads out of {self.workspace}")
        return path

    def path_of(self, fn_id: str, policy: str = "") -> Path:
        """Where the function's best source under a policy is kept: always a plain name directly in
        `state/best`. No `slug` has a dot in it."""
        kind = f".{hashlib.sha256(policy.encode()).hexdigest()[:8]}" if policy else ""
        return self._direct(self.folder / f"{slug(fn_id)}{kind}.cpp")

    def history(self, fn_id: str) -> list[AttemptRecord]:
        """The function's records, oldest first. A line that can't be read tells nothing."""
        if self._index is not None:
            return self._index.get(fn_id, []).copy()
        return [one for one in self._records() if one.fn_id == fn_id]

    def _records(self) -> Iterator[AttemptRecord]:
        try:
            lines = retry_permission_error(self._direct(self.log).read_bytes).splitlines()
        except OSError:
            return
        for line in lines:
            try:
                record = _decode_line(line)
            except (ValueError, RecursionError, TypeError, OverflowError):
                continue
            if record.outcome != "TAMPER":
                yield record

    def _source_of(self, record: AttemptRecord, task: FunctionTask) -> bytes | None:
        """The source that a record names, or None if the file is gone, is not that source or may not
        be compiled for this task. OSError if it is there and can't be read."""
        path = self.path_of(record.fn_id, record.policy)
        try:
            with retry_permission_error(lambda: open(path, "rb")) as handle:
                source = handle.read(MAX_WORK_BYTES + 1)
        except (FileNotFoundError, NotADirectoryError):
            return None
        if hashlib.sha256(source).hexdigest() != record.best_source_sha256:
            return None
        return source if _seed_allowed(source, task) else None

    def control(self, task: FunctionTask, hooks: Hooks) -> tuple[bytes, float] | None:
        """A complete, previously scored near miss under exactly today's build inputs."""
        record = next((r for r in reversed(self.history(task.fn_id))
                       if r.best_source_sha256 and r.policy == _name_of(task)), None)
        if (not record or record.is_transient or record.outcome != "UNMATCHED"
                or not record.check_scope or record.check_scope != check_scope(task, hooks)):
            return None
        source = self._source_of(record, task)
        return (source, record.best_ratio) if source else None

    def resume(self, task: FunctionTask, hooks: Hooks) -> Resume:
        """The earlier best source with what `hooks.check` says of it now. The ratio in the log
        decides nothing, but that a source of another policy is compiled too if it claims more than
        this policy's own now has. An own source that can't be checked is not given up."""
        history, own = self.history(task.fn_id), _name_of(task)
        newest = {one.policy: one for one in history if one.best_source_sha256}
        start, unchecked, seen = None, None, set()
        for record in sorted(newest.values(), key=lambda one: (one.policy != own, -one.best_ratio)):
            if start and (start.check.verified or record.best_ratio <= start.check.match_ratio):
                break
            if record.best_source_sha256 in seen:
                continue
            seen.add(record.best_source_sha256)
            try:
                source = self._source_of(record, task)
                check = source and run_check(lambda data: hooks.check(task, data), source)
            except (TamperError, CleanRoomViolation):
                raise
            except (OSError, subprocess.SubprocessError):
                check = CheckResult(0.0, has_transient=True)
            if check and not check.is_complete:
                unchecked = record if record.policy == own else unchecked
            elif check and (start is None or _is_closer(Candidate(source, check), start)):
                start = Candidate(source, check)
        scope = check_scope(task, hooks) if history else ""
        technique = _technique(scope, task)
        # A custom check without build keys cannot establish the same verifier on replay.
        keyed = hooks.scope_keys is not None or hooks.verdict_keys is not None
        digest = hashlib.sha256(start.source).hexdigest() if start else ""
        exhausted = keyed and bool(technique) and any(
            r.check_scope == scope and r.exhausted_6c_scope == technique
            and r.best_source_sha256 == digest for r in history
        )
        windows = [r for r in history if scope and r.tie_window_blocked and r.policy == own
                   and (r.header_wave_id, r.check_scope) == (task.header_wave_id, scope)]
        context = _context_hash(task, hooks) if windows else ""
        blocked_sources = {r.best_source_sha256 for r in windows if r.context_hash == context}
        blocked = bool(blocked_sources)
        skip = blocked or (exhausted and unchecked is None)
        # Without a source its dead ends do not hold either: they were only worse than that.
        if start is None or start.check.verified:
            return Resume(start, unchecked=unchecked, exhausted_6c=skip, tie_window_blocked=blocked)
        was_in_6d = any(
            one.best_source_sha256 == digest and one.outcome in _AFTER_6D
            and (one.header_wave_id, one.check_scope) == (task.header_wave_id, scope)
            for one in history
        )  # fmt: skip
        dead_ends = self._dead_ends(history, scope, start.check.match_ratio)
        state = "tie_window" if digest in blocked_sources else was_in_6d
        return Resume(start, dead_ends, unchecked, state, skip, blocked)

    @staticmethod
    def _dead_ends(history: list[AttemptRecord], scope: str, ratio: float) -> frozenset[bytes]:
        """What failed under exactly the present headers, compilers and rules. If the best source
        does worse than was noted there, something else has changed, and nothing of it holds."""
        same = [one for one in history if scope and one.check_scope == scope]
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
        is_transient = not check.is_complete or (
            unchecked is not None and check.match_ratio <= unchecked.best_ratio
        )
        is_kept = not is_transient and check.match_ratio > 0.0 and _seed_allowed(source, task)
        # Taken after the wave: headers that changed since it began leave no scope, so no dead ends.
        scope = check_scope(task, hooks)
        window = entry.outcome == "HEADER_REQUEST" and any(
            item.request.request_id == entry.reason and item.request.kind == "decl_count_window"
            for item in list_requests(self.workspace)
        )
        record = AttemptRecord(
            task.fn_id, task.header_wave_id, entry.outcome, check.match_ratio,
            datetime.now(UTC).isoformat(timespec="seconds"),
            hashlib.sha256(source).hexdigest() if is_kept else "",
            tuple(sorted(set(match.tried))) if scope else (), scope,
            "", is_transient,
            entry.attempts, entry.output_tokens, _name_of(task), check.mismatch_class, check.sem_excess,
            _technique(scope, task) if match.exhausted_6c and not is_transient and not window else "",
            tie_window_blocked=window, context_hash=_context_hash(task, hooks) if window else "",
        )  # fmt: skip
        path, log = self.path_of(task.fn_id, record.policy), self._direct(self.log)
        with FileLock(lock_path_for(log)):
            if is_kept:
                atomic_write_bytes(path, source)
            self._append(record)
        return record

    def _append(self, record: AttemptRecord) -> None:
        line = _line_of(record)
        self.log.parent.mkdir(parents=True, exist_ok=True)
        with open(self.log, "ab+") as handle:
            if handle.tell():
                handle.seek(-1, os.SEEK_END)
                if handle.read(1) != b"\n":  # a writer that was stopped in the middle of a line
                    handle.write(b"\n")
            handle.write(line + b"\n")
        if self._index is not None:
            self._index.setdefault(record.fn_id, []).append(record)
        if record.check_scope or record.tie_window_blocked:
            self._provisional.append(line)

    def _take_back(self, lines: list[bytes]) -> None:
        """Leave the scope and the failures out of these lines. Their best sources stay: those are
        compiled again before they count."""
        if not lines:
            return
        doubtful = set(lines)
        with FileLock(lock_path_for(self._direct(self.log))):
            kept = retry_permission_error(self.log.read_bytes).splitlines(keepends=True)
            for number, line in enumerate(kept):
                if line.rstrip(b"\r\n") in doubtful:
                    record = AttemptRecord.from_json(loads_json(line))
                    cleared = replace(record, check_scope="", tried_sha256s=(), exhausted_6c_scope="",
                                      tie_window_blocked=False, context_hash="")
                    kept[number] = _line_of(cleared) + b"\n"
            atomic_write_bytes(self.log, b"".join(kept))


def _name_of(task: FunctionTask) -> str:
    return task.policy.stamp.strip()


def _line_of(record: AttemptRecord) -> bytes:
    text = json.dumps(record.to_json(), sort_keys=True, separators=(",", ":"), allow_nan=False)
    return text.encode("ascii")


# Resolve annotations once for the hot path, retaining strict field and hash validation.
_FIELDS = get_type_hints(AttemptRecord)
_OUTCOMES = get_args(Outcome)


def _decode_line(line: bytes) -> AttemptRecord:
    data = loads_json(line)
    if not isinstance(data, dict):
        raise ValueError("expected an attempt")
    for key, value in data.items():
        if key == "outcome":
            if value not in _OUTCOMES:
                raise ValueError("unknown outcome")
        elif key == "tried_sha256s":
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise ValueError("invalid hashes")
            data[key] = tuple(value)
        elif key == "best_ratio" and type(value) is int:
            data[key] = float(value)
        elif key == "mismatch_class" and value is not None:
            if not isinstance(value, dict) or any(type(v) is not bool for v in value.values()):
                raise ValueError("invalid mismatch flags")
            data[key] = MismatchClass(**value)
        elif key != "mismatch_class" and type(value) is not _FIELDS.get(key):
            raise ValueError("invalid attempt field")
    return AttemptRecord(**data)
