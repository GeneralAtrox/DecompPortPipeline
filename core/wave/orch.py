"""Run one wave: functions leaf first by Louvain community, the next one prefetched, admissions
held back by the RAM brake, and every outcome written to the workspace's ledger. What an earlier
wave matched is taken over, not matched again; what it left open goes on from its best source."""
from __future__ import annotations

import os
import subprocess
import time
import warnings
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path

from core.cleanroom import CleanRoomViolation
from core.wave.failure_reason import clipped, tool_failure
from core.wave.louvain import bottom_up_order
from core.wave.orch_attempts import AttemptLedger
from core.wave.orch_loop import Match, match_function
from core.wave.orch_matched import MatchedSources, RetryLater, keys_of, stamped, try_again
from core.wave.orch_support import Prefetcher, RateLimitError, read_ledger, record_entry
from core.wave.orch_types import Candidate, FunctionTask, Hooks, LedgerEntry, OrchSettings, WaveReport
from core.ram_brake import RamBrake, RamBrakeTimeoutError
from core.worker.sealed_text import TamperError
from core.wave.verdict_memo import VerdictMemo
from core.wave.calibrate import calibrate
from matching.multi_ver import CompilerUnavailable


def order_tasks(tasks: Sequence[FunctionTask]) -> list[FunctionTask]:
    by_id = {task.fn_id: task for task in tasks}
    if len(by_id) != len(tasks):
        raise ValueError("two tasks have the same function id")
    ranks = {t.fn_id: t.prepare_rank for t in tasks if t.prepare_rank is not None}
    order = bottom_up_order({fn: task.callees for fn, task in by_id.items()}, ranks)
    return [by_id[fn] for fn in order]


class Orchestrator:
    def __init__(
        self,
        hooks: Hooks,
        workspace: str | os.PathLike[str],
        settings: OrchSettings | None = None,
        *,
        memo: VerdictMemo | None = None,
        ram_brake: RamBrake | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.hooks, self.workspace = hooks, Path(workspace)
        self.settings = settings or OrchSettings()
        self.memo = memo or VerdictMemo(self.workspace / "state" / "verdicts")
        self.sources = MatchedSources(self.workspace, self.settings.matched_dir)
        self.attempts = AttemptLedger(self.workspace)
        self.ram_brake = ram_brake or RamBrake(self.settings.ram_brake_pct)
        self._sleep = sleep
        self._start: Candidate | None = None  # the current function's refuted match

    def run_wave(self, tasks: Sequence[FunctionTask], *, skip_calibrate: bool = False) -> WaveReport:
        """One function's error is its own outcome. A host that stays short of RAM or a service
        that keeps refusing ends the wave, and leaves the rest without an outcome."""
        ordered = order_tasks(tasks)
        with self.attempts.wave(self.hooks):
            return self._ordered_wave(ordered, skip_calibrate)

    def _ordered_wave(self, ordered: list[FunctionTask], skip_calibrate: bool) -> WaveReport:
        if not skip_calibrate:
            try:
                calibrate(ordered, self.hooks, self.sources, self.attempts, self.ram_brake)
            except (TamperError, CleanRoomViolation):
                raise
            except (OSError, subprocess.SubprocessError, CompilerUnavailable, RateLimitError) as error:
                # Includes RamBrakeTimeoutError and failures reading a kept source.
                raise RetryLater(f"calibration incomplete: {type(error).__name__}: {error}") from error
        entries: dict[str, LedgerEntry] = {}
        reused: list[str] = []
        stopped = None
        previous = read_ledger(self.workspace).functions
        with Prefetcher(self.hooks.prepare) as prefetch:
            for index, task in enumerate(ordered):
                try:
                    self.ram_brake.admit()
                except RamBrakeTimeoutError:
                    stopped = "ram_brake"
                    break
                packet = prefetch.claim(task)
                if index + 1 < len(ordered) and self.ram_brake.is_clear():
                    prefetch.start(ordered[index + 1])
                refuted: list[str] = []  # the hash of an earlier match that is none any more
                try:
                    old = previous.get(task.fn_id)
                    if entry := self._reused(task, refuted, old):
                        entries[task.fn_id] = replace(entry, attempts=0, output_tokens=0)
                        reused.append(task.fn_id)
                        if entry != old:
                            record_entry(self.workspace, task.fn_id, entry)
                        continue
                    entry = self._run(task, packet)
                except RateLimitError:
                    stopped = "rate_limit"
                    break
                except TamperError as error:
                    entry = LedgerEntry("TAMPER", reason=clipped(str(error)))
                except RetryLater as error:  # its match stays in the ledger
                    entry = LedgerEntry("RETRY", reason=clipped(f"an earlier match: {error}"))
                except Exception as error:  # a failing tool costs this function, not the wave
                    entry = LedgerEntry("UNMATCHED", reason=tool_failure(error))
                entries[task.fn_id] = entry
                record_entry(self.workspace, task.fn_id, entry, "".join(refuted))
        order = tuple(task.fn_id for task in ordered)
        return WaveReport(order, entries, stopped, tuple(reused))

    def _reused(self, task: FunctionTask, refuted: list[str], entry: LedgerEntry | None) -> LedgerEntry | None:
        """The entry of an earlier wave if its source still matches in every build."""
        self._start = None
        if entry is None or not entry.is_match or task.missing_builds:
            return None
        source = self.sources.load(entry)
        if source is None:
            refuted.append(entry.source_sha256)
            return None
        again = try_again(task, entry, source, self.hooks, self.memo)
        if again.refuted:
            refuted.append(entry.source_sha256)
        self._start = again.start
        return again.entry

    def _run(self, task: FunctionTask, packet: Callable) -> LedgerEntry:
        prepared = packet()
        # What is no match any more may have less left of it than an older near miss.
        resume = self.attempts.resume(task, self.hooks).or_from(self._start)
        match: Match = match_function(
            task, prepared, self.hooks, self.settings, workspace=self.workspace,
            sleep=self._sleep, start=resume.start, dead_ends=resume.dead_ends,
            exhausted_6d=resume.exhausted_6d, exhausted_6c=resume.exhausted_6c,
        )  # fmt: skip
        if match.entry.outcome == "MODE_C_ACCEPTED" and match.mode_c_verdict is not None:
            from modes.mode_c.records import record_mode_c

            record_mode_c(self.workspace, task.fn_id, match.mode_c_verdict, match.mode_c_source, unit=task.unit)
            return match.entry
        if match.check is None:
            try:
                self.attempts.save(task, match, self.hooks, resume.unchecked)
            except OSError as error:  # it costs the next wave its start, not this one its outcome
                warnings.warn(f"{task.fn_id}: its best source is not kept: {error}", stacklevel=2)
            return match.entry
        # Only a match is remembered, and its source before anything that speaks of it.
        path, digest = self.sources.save(task.fn_id, match.source)
        for key, result in match.check.memo_entries:
            self.memo.record(key, result)
        return stamped(task, replace(
            match.entry, matched_source_path=path, source_sha256=digest,
            verdict_keys=keys_of(match.check),
        ))  # fmt: skip
