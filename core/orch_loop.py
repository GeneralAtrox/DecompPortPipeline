"""One function through the four subtiers of Stages 5 and 6.

6A compiles the starter, 6B probes the compiler and lets the doctor try a near miss once, 6C gives a
bounded worker a sealed sandbox and 6D runs the deterministic tools. Only 6C costs model tokens.
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from dataclasses import dataclass

from core.header_requests import enqueue_request
from core.orch_support import with_backoff
from core.orch_types import (
    Candidate,
    FunctionTask,
    Hooks,
    LedgerEntry,
    OrchSettings,
    Outcome,
    Prepared,
)
from core.sandbox import CheckResult, SandboxSession, SessionResult, WorkerSandbox, run_check
from core.short_root import DEFAULT_SHORT_ROOT


@dataclass(frozen=True)
class Match:
    """`check` and `source` are set only when the function matched: the source is then to be saved,
    and the check's memo entries may be remembered."""

    entry: LedgerEntry
    check: CheckResult | None = None
    source: bytes = b""


def match_function(
    task: FunctionTask,
    prepared: Prepared,
    hooks: Hooks,
    settings: OrchSettings,
    *,
    workspace: str | os.PathLike[str],
    sleep: Callable[[float], None] = time.sleep,
    start: Candidate | None = None,
) -> Match:
    """`start` is an earlier source of the function, used if it comes closer than the starter."""
    spent = {"attempts": 0, "output_tokens": 0}
    absent = f"no compiler here for {', '.join(task.missing_builds)}" if task.missing_builds else ""

    def matched(outcome: Outcome, source: bytes, check: CheckResult, closed_by: str) -> Match:
        if absent:
            return stopped("MODE_B_CAPPED", 1.0, f"it matches in the other builds, but {absent}")
        closed = tuple(sorted({*check.builds, *task.twin_builds}))
        entry = LedgerEntry(outcome, 1.0, closed, closed_by=closed_by, **spent)
        return Match(entry, check, source)

    def stopped(outcome: Outcome, ratio: float, reason: str = "", padding: int = 0) -> Match:
        return Match(LedgerEntry(outcome, ratio, reason=reason, padding_count=padding, **spent))

    # 6A
    source = prepared.starter.encode("utf-8")
    check = run_check(lambda data: hooks.check(task, data), source)
    if check.verified:
        return matched("MATCHED_6A", source, check, "starter")
    if start is not None and start.check.match_ratio > check.match_ratio:
        source, check = start.source, start.check
    fast_track = check.cfg_matches and check.match_ratio >= settings.fast_track_ratio

    # 6B
    has_worker = not fast_track and hooks.worker is not None and not task.is_capped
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
                return matched("MATCHED_6B", found.source, found.check, found.closed_by or name)
            if found.check.match_ratio > check.match_ratio:
                source, check = found.source, found.check

    # 6C
    if has_worker:
        session = _worker_session(task, prepared, source, check, hooks, settings, workspace, sleep)
        spent = {"attempts": session.attempts, "output_tokens": session.output_tokens}
        if session.outcome == "MATCHED":
            return matched("MATCHED_6C", session.source, session.check, "worker")
        if session.outcome == "TAMPER":
            return stopped("TAMPER", check.match_ratio, session.tamper_reason or "")
        if session.outcome == "HEADER_REQUEST":
            request = session.header_request.request_id
            return stopped("HEADER_REQUEST", session.best_ratio, request)
        if session.best_check is not None:
            source, check = session.best_source, session.best_check

    # 6D
    ratio = check.match_ratio
    if hooks.subtier_6d is not None:
        found = hooks.subtier_6d(task, source, check)
        if found is not None:
            if found.check.verified:
                return matched("MATCHED_6D", found.source, found.check, found.closed_by or "6d")
            ratio = max(ratio, found.check.match_ratio)
            if found.request is not None:  # it lacks declarations, not a better source
                enqueue_request(workspace, found.request)
                name = found.request.request_id
                return stopped("HEADER_REQUEST", ratio, name, found.padding)
    return stopped("MODE_B_CAPPED" if task.is_capped else "UNMATCHED", ratio, absent)


def _worker_session(
    task: FunctionTask, prepared: Prepared, source: bytes, check: CheckResult, hooks: Hooks,
    settings: OrchSettings, workspace: str | os.PathLike[str],
    sleep: Callable[[float], None],
) -> SessionResult:  # fmt: skip
    def worker(request):
        return with_backoff(
            lambda: hooks.worker(task, request), retries=settings.rate_limit_retries,
            base_s=settings.backoff_base_s, cap_s=settings.backoff_cap_s, sleep=sleep,
        )  # fmt: skip

    key = f"{os.path.abspath(workspace)}:{task.fn_id}"
    root = settings.temp_root or DEFAULT_SHORT_ROOT
    with WorkerSandbox(prepared.sealed_files(), source, key=key, root=root, policy=task.policy) as sandbox:
        return SandboxSession(
            sandbox, worker, lambda data: hooks.check(task, data), settings.limits,
            check, workspace,
        ).run()  # fmt: skip
