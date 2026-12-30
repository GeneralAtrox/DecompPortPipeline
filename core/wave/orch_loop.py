"""One function through the four subtiers of Stages 5 and 6.

6A compiles the starter, 6B probes the compiler and lets the doctor try a near miss once, 6C gives a
bounded worker a sealed sandbox and 6D runs the deterministic tools. Only 6C costs model tokens.
"""
from __future__ import annotations

import hashlib
import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Literal

from core.wave.failure_reason import clipped, open_reason
from core.headers.requests import enqueue_request
from core.wave.orch_support import with_backoff
from core.wave.profile import effective_limits
from core.wave.orch_types import (
    Candidate,
    FunctionTask,
    Hooks,
    LedgerEntry,
    OrchSettings,
    Outcome,
    Prepared,
)
from core.worker.sandbox import CheckResult, SandboxSession, SessionResult, WorkerSandbox, run_check
from core.short_root import DEFAULT_SHORT_ROOT

SixDState = bool | Literal["tie_window"]


@dataclass(frozen=True)
class Match:
    """`check` and `source` are set only when the function matched: the source is then to be saved,
    and the check's memo entries may be remembered.

    Without a match `best_source` came closest, `best_check` is what this wave's verifier said of it
    and `tried` are the SHA-256 of all that was compiled in vain. After tampering they are empty."""

    entry: LedgerEntry
    check: CheckResult | None = None
    source: bytes = b""
    best_source: bytes = b""
    best_check: CheckResult | None = None
    tried: tuple[str, ...] = ()
    exhausted_6c: bool = False
    mode_c_verdict: Mapping[str, object] | None = None
    mode_c_source: bytes = b""


def match_function(
    task: FunctionTask,
    prepared: Prepared,
    hooks: Hooks,
    settings: OrchSettings,
    *,
    workspace: str | os.PathLike[str],
    sleep: Callable[[float], None] = time.sleep,
    start: Candidate | None = None,
    dead_ends: frozenset[bytes] = frozenset(),
    exhausted_6d: SixDState = False,
    exhausted_6c: bool = False,
) -> Match:
    """`start` is an earlier source of the function with this wave's check of it, used if it matches
    or comes closer than the starter. `dead_ends` are sources that a worker need not try again.
    `exhausted_6d` says that 6D had `start` before, with all else as it is now: it is then no
    reason to pass over the worker. Only a pending tie window also suppresses the solver."""
    tried: list[str] = []
    stalled = False
    spent = {"attempts": 0, "output_tokens": 0}
    absent = f"no compiler here for {', '.join(task.missing_builds)}" if task.missing_builds else ""

    def matched(outcome: Outcome, source: bytes, check: CheckResult, closed_by: str) -> Match:
        if absent:
            reason = f"it matches in the other builds, but {absent}"
            return stopped("MODE_B_CAPPED", 1.0, reason, best=Candidate(source, check))
        closed = tuple(sorted({*check.builds, *task.twin_builds}))
        entry = LedgerEntry(outcome, 1.0, closed, closed_by=closed_by, **spent)
        return Match(entry, check, source)

    def stopped(
        outcome: Outcome, ratio: float, reason: str = "", padding: int = 0,
        best: Candidate | None = None,
    ) -> Match:  # fmt: skip
        entry = LedgerEntry(
            outcome, ratio, reason=clipped(reason), padding_count=padding,
            mismatch_class=best.check.mismatch_class if best else None,
            sem_excess=best.check.sem_excess if best else 0, **spent,
        )
        if best is None:
            return Match(entry)
        hashes = tuple(dict.fromkeys(tried))
        return Match(entry, best_source=best.source, best_check=best.check, tried=hashes, exhausted_6c=stalled)

    def note(source: bytes, check: CheckResult) -> None:
        if check.is_complete and not check.verified:
            tried.append(hashlib.sha256(source).hexdigest())

    def record_step(
        before_source: bytes, before_check: CheckResult,
        after_source: bytes, after_check: CheckResult, closed_by: str,
    ) -> None:
        if hooks.on_transition is not None:
            hooks.on_transition(task, before_source, before_check, after_source, after_check, closed_by)

    # 6A
    source = prepared.starter.encode("utf-8")
    if start is not None:
        if start.check.verified:
            return matched("MATCHED_6A", start.source, start.check, "best_source")
        note(start.source, start.check)
    if start is not None and start.source == source:
        check = start.check
    else:
        check = run_check(lambda data: hooks.check(task, data), source)
    if check.verified:
        return matched("MATCHED_6A", source, check, "starter")
    note(source, check)
    if start is not None and start.check.match_ratio > check.match_ratio:
        source, check = start.source, start.check
    is_done_in_6d = exhausted_6d and start is not None and source == start.source
    is_near = check.cfg_matches and check.match_ratio >= settings.fast_track_ratio
    fast_track = is_near and not is_done_in_6d

    # 6B
    has_worker = not exhausted_6c and not fast_track and hooks.worker is not None and not task.is_capped
    for name, tool, wanted in (
        ("probe", hooks.probe, not fast_track),
        ("doctor", hooks.doctor, has_worker),  # otherwise 6D is next, which begins with it
    ):
        if tool is None or not wanted:
            continue
        if name == "doctor" and check.match_ratio < settings.doctor_ratio:
            continue
        found = tool(task, source, check)
        if found is not None:
            if found.check.verified:
                record_step(source, check, found.source, found.check, found.closed_by or name)
                return matched("MATCHED_6B", found.source, found.check, found.closed_by or name)
            note(found.source, found.check)
            if found.check.match_ratio > check.match_ratio:
                record_step(source, check, found.source, found.check, found.closed_by or name)
                source, check = found.source, found.check

    # 6C
    if has_worker:
        session, transitions = _worker_session(
            task, prepared, source, check, hooks, settings, workspace, sleep, dead_ends
        )
        spent = {"attempts": session.attempts, "output_tokens": session.output_tokens}
        if session.outcome == "TAMPER":
            return stopped("TAMPER", check.match_ratio, session.tamper_reason or "")
        for before_s, before_c, after_s, after_c in transitions:
            record_step(before_s, before_c, after_s, after_c, "worker")
        if session.outcome == "MATCHED":
            return matched("MATCHED_6C", session.source, session.check, "worker")
        stalled = not session.has_transient and (
            session.outcome == "STALL_CUTOFF"
            or session.outcome in ("TOKEN_CAP", "ATTEMPT_CAP") and session.best_ratio <= check.match_ratio
        )
        tried += session.tried
        if session.best_check is not None:
            source, check = session.best_source, session.best_check
        if session.outcome == "HEADER_REQUEST":
            enqueue_request(workspace, session.header_request, pending_source=session.pending_source)
            request, best = session.header_request.request_id, Candidate(source, check)
            return stopped("HEADER_REQUEST", session.best_ratio, request, best=best)

    # 6D
    ratio = check.match_ratio
    waiting = exhausted_6d == "tie_window" and start is not None and source == start.source
    if hooks.subtier_6d is not None and not waiting:
        found = hooks.subtier_6d(task, source, check)
        if found is not None:
            if found.check.verified:
                record_step(source, check, found.source, found.check, found.closed_by or "6d")
                return matched("MATCHED_6D", found.source, found.check, found.closed_by or "6d")
            note(found.source, found.check)
            if found.check.match_ratio > ratio:
                record_step(source, check, found.source, found.check, found.closed_by or "6d")
                stalled = False  # 6C has never had this better starting point
                source, check, ratio = found.source, found.check, found.check.match_ratio
            if found.request is not None:  # it lacks declarations, not a better source
                enqueue_request(workspace, found.request)
                name = found.request.request_id
                return stopped("HEADER_REQUEST", ratio, name, found.padding, Candidate(source, check))
    if hooks.mode_c is not None and source:
        verdict = hooks.mode_c(task, source)
        if isinstance(verdict, Mapping) and verdict.get("mode") == "C" and verdict.get("behavioral_accepted") is True:
            entry = LedgerEntry(
                "MODE_C_ACCEPTED", ratio, reason=clipped("behavioral Mode C accepted"),
                mismatch_class=check.mismatch_class, sem_excess=check.sem_excess, **spent,
            )
            return Match(entry, mode_c_verdict=dict(verdict), mode_c_source=source)
    outcome = "MODE_B_CAPPED" if task.is_capped else "UNMATCHED"
    return stopped(outcome, ratio, open_reason(absent, check), best=Candidate(source, check))


def _worker_session(
    task: FunctionTask, prepared: Prepared, source: bytes, check: CheckResult, hooks: Hooks,
    settings: OrchSettings, workspace: str | os.PathLike[str],
    sleep: Callable[[float], None], dead_ends: frozenset[bytes],
) -> tuple[SessionResult, list[tuple[bytes, CheckResult, bytes, CheckResult]]]:  # fmt: skip
    def worker(request):
        return with_backoff(
            lambda: hooks.worker(task, request), retries=settings.rate_limit_retries,
            base_s=settings.backoff_base_s, cap_s=settings.backoff_cap_s, sleep=sleep,
        )  # fmt: skip

    transitions: list[tuple[bytes, CheckResult, bytes, CheckResult]] = []
    best = [source, check]

    def checked(data: bytes) -> CheckResult:
        result = hooks.check(task, data)
        if hooks.on_transition is not None and result.is_complete and not result.lint_rejected:
            if result.verified or result.match_ratio > best[1].match_ratio:
                transitions.append((best[0], best[1], data, result))
                best[0], best[1] = data, result
        return result

    key = f"{os.path.abspath(workspace)}:{task.fn_id}"
    root = settings.temp_root or DEFAULT_SHORT_ROOT
    limits = effective_limits(task, settings)
    with WorkerSandbox(prepared.sealed_files(), source, key=key, root=root, policy=task.policy) as sandbox:
        session = SandboxSession(
            sandbox, worker, checked, limits, check, None, dead_ends,
        ).run()
    return session, transitions
