"""One function through the four subtiers of Stages 5 and 6.

6A compiles the starter, 6B probes the compiler, 6C gives a bounded worker a sealed sandbox and 6D
runs the deterministic tools. Only 6C costs model tokens.
"""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from dataclasses import dataclass

from core.orch_support import with_backoff
from core.orch_types import FunctionTask, Hooks, LedgerEntry, OrchSettings, Outcome, Prepared
from core.sandbox import CheckResult, SandboxSession, SessionResult, WorkerSandbox, run_check
from core.short_root import DEFAULT_SHORT_ROOT


@dataclass(frozen=True)
class Match:
    """`check` is set only when the function matched: its memo entries may then be remembered."""

    entry: LedgerEntry
    check: CheckResult | None = None


def match_function(
    task: FunctionTask,
    prepared: Prepared,
    hooks: Hooks,
    settings: OrchSettings,
    *,
    workspace: str | os.PathLike[str],
    sleep: Callable[[float], None] = time.sleep,
) -> Match:
    spent = {"attempts": 0, "output_tokens": 0}

    def matched(outcome: Outcome, check: CheckResult) -> Match:
        closed = tuple(sorted({*check.builds, *task.twin_builds}))
        return Match(LedgerEntry(outcome, 1.0, closed, **spent), check)

    def stopped(outcome: Outcome, ratio: float, reason: str = "") -> Match:
        return Match(LedgerEntry(outcome, ratio, reason=reason, **spent))

    # 6A
    source = prepared.starter.encode("utf-8")
    check = run_check(lambda data: hooks.check(task, data), source)
    if check.verified:
        return matched("MATCHED_6A", check)
    fast_track = check.cfg_matches and check.match_ratio >= settings.fast_track_ratio

    # 6B
    if not fast_track and hooks.probe is not None:
        found = hooks.probe(task, source, check)
        if found is not None:
            if found.check.verified:
                return matched("MATCHED_6B", found.check)
            if found.check.match_ratio > check.match_ratio:
                source, check = found.source, found.check

    # 6C
    if not fast_track and hooks.worker is not None and task.mode_cap != "mode_b":
        session = _worker_session(task, prepared, source, check, hooks, settings, workspace, sleep)
        spent = {"attempts": session.attempts, "output_tokens": session.output_tokens}
        if session.outcome == "MATCHED":
            return matched("MATCHED_6C", session.check)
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
                return matched("MATCHED_6D", found.check)
            ratio = max(ratio, found.check.match_ratio)
    return stopped("MODE_B_CAPPED" if task.mode_cap == "mode_b" else "UNMATCHED", ratio)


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
    with WorkerSandbox(prepared.sealed_files(), source, key=key, root=root) as sandbox:
        return SandboxSession(
            sandbox, worker, lambda data: hooks.check(task, data), settings.limits,
            check, workspace,
        ).run()  # fmt: skip
