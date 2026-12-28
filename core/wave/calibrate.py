"""Check a bounded sample of known outcomes against live compiles before any wave writes.

Only compare sources under the inputs that established their verdict. Changed inputs are
normal re-verifications, handled by the wave itself. Calibration never consults VerdictMemo.
"""
from __future__ import annotations

import math
from collections.abc import Sequence

from core.wave.orch_attempts import AttemptLedger, refusal
from core.wave.orch_matched import MatchedSources, RetryLater
from core.wave.orch_support import read_ledger
from core.wave.orch_types import FunctionTask, Hooks
from core.ram_brake import RamBrake
from core.worker.sandbox import run_check

MATCHED_LIMIT, OPEN_LIMIT = 8, 4


class CalibrationError(ValueError):
    """A control could not reproduce the host's previous verdict."""


def calibrate(
    tasks: Sequence[FunctionTask], hooks: Hooks, sources: MatchedSources,
    attempts: AttemptLedger, brake: RamBrake,
) -> tuple[int, int]:
    ledger = read_ledger(sources.workspace).functions
    matched = opened = 0
    for task in tasks:
        if matched == MATCHED_LIMIT and opened == OPEN_LIMIT:
            break
        entry = ledger.get(task.fn_id)
        if entry is None or task.missing_builds:
            continue
        if entry.is_match:
            if matched == MATCHED_LIMIT or entry.header_wave_id != task.header_wave_id:
                continue
            if any(getattr(entry, k) != v for k, v in task.policy.to_json().items()):
                continue
            source = sources.load(entry)
            if not source or refusal(source, task):
                continue
            if hooks.verdict_keys and hooks.verdict_keys(task, source) != entry.verdict_keys:
                continue
            expected = 1.0
            matched += 1
        else:
            if opened == OPEN_LIMIT or entry.outcome != "UNMATCHED":
                continue
            control = attempts.control(task, hooks)
            if control is None:
                continue
            source, expected = control
            opened += 1
        brake.admit()
        result = run_check(lambda data: hooks.check(task, data), source)
        if not result.is_complete:
            raise RetryLater(f"calibration incomplete for {task.fn_id}: {result.detail or 'no verdict'}")
        if result.verified != entry.is_match or not math.isclose(result.match_ratio, expected, abs_tol=1e-9):
            raise CalibrationError(
                f"calibration failed for {task.fn_id}: expected {entry.outcome} at {expected:.2%}, "
                f"live check returned {'match' if result.verified else 'mismatch'} "
                f"at {result.match_ratio:.2%}"
            )
    return matched, opened
