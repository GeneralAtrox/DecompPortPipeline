"""Run one wave: functions leaf first by Louvain community, the next one prefetched, admissions
held back by the RAM brake, and every outcome written to the workspace's ledger."""
from __future__ import annotations

import os
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from core.louvain import bottom_up_order
from core.orch_loop import Match, match_function
from core.orch_support import Prefetcher, RateLimitError, record_entry
from core.orch_types import FunctionTask, Hooks, LedgerEntry, OrchSettings, WaveReport
from core.ram_brake import RamBrake, RamBrakeTimeoutError
from core.verdict_memo import VerdictMemo


def order_tasks(tasks: Sequence[FunctionTask]) -> list[FunctionTask]:
    by_id = {task.fn_id: task for task in tasks}
    if len(by_id) != len(tasks):
        raise ValueError("two tasks have the same function id")
    return [by_id[fn] for fn in bottom_up_order({fn: by_id[fn].callees for fn in by_id})]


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
        self.ram_brake = ram_brake or RamBrake(self.settings.ram_brake_pct)
        self._sleep = sleep

    def run_wave(self, tasks: Sequence[FunctionTask]) -> WaveReport:
        """One function's error is its own outcome. A host that stays short of RAM or a service
        that keeps refusing ends the wave, and leaves the rest without an outcome."""
        ordered = order_tasks(tasks)
        entries: dict[str, LedgerEntry] = {}
        stopped = None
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
                try:
                    entry = self._run(task, packet)
                except RateLimitError:
                    stopped = "rate_limit"
                    break
                except Exception as error:  # a failing tool costs this function, not the wave
                    entry = LedgerEntry("UNMATCHED", reason=f"{type(error).__name__}: {error}")
                entries[task.fn_id] = entry
                record_entry(self.workspace, task.fn_id, entry)
        return WaveReport(tuple(task.fn_id for task in ordered), entries, stopped)

    def _run(self, task: FunctionTask, packet: Callable) -> LedgerEntry:
        match: Match = match_function(
            task, packet(), self.hooks, self.settings, workspace=self.workspace, sleep=self._sleep
        )
        if match.check is not None:  # only a match is remembered
            for key, result in match.check.memo_entries:
                self.memo.record(key, result)
        return match.entry
