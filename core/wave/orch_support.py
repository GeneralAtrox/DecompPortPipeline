"""Rate-limit backoff, the 1-deep prefetch and the wave ledger."""
from __future__ import annotations

import os
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any, TypeVar

from core.filelock import atomic_update_json, read_json
from core.wave.orch_types import FunctionTask, LedgerEntry, Prepared, WaveLedger

T = TypeVar("T")
PREFETCH_THREAD = "dp-prefetch"


class RateLimitError(RuntimeError):
    """The model service refused a request for now. `retry_after_s` is what it asked to wait."""

    def __init__(self, message: str = "rate limited", retry_after_s: float | None = None) -> None:
        super().__init__(message)
        self.retry_after_s = retry_after_s


def with_backoff(
    call: Callable[[], T], *, retries: int = 5, base_s: float = 1.0, cap_s: float = 60.0,
    sleep: Callable[[float], None] = time.sleep,
) -> T:  # fmt: skip
    """Call again after a `RateLimitError`, waiting twice as long each time, `retries` times."""
    for attempt in range(retries + 1):
        try:
            return call()
        except RateLimitError as error:
            if attempt == retries:
                raise
            delay = max(base_s * 2**attempt, error.retry_after_s or 0.0)
            sleep(min(delay, cap_s))
    raise ValueError("retries must be 0 or more")


class Prefetcher:
    """Prepare the next function while the current one runs: never more than one ahead. Leaving
    the `with` block cancels what has not started and joins the thread."""

    def __init__(self, prepare: Callable[[FunctionTask], Prepared]) -> None:
        self._prepare = prepare
        self._pool = ThreadPoolExecutor(1, thread_name_prefix=PREFETCH_THREAD)
        self._pending: tuple[FunctionTask, Future[Prepared]] | None = None

    def __enter__(self) -> Prefetcher:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._pool.shutdown(wait=True, cancel_futures=True)

    def start(self, task: FunctionTask) -> None:
        if self._pending is None:
            self._pending = task, self._pool.submit(self._prepare, task)

    def claim(self, task: FunctionTask) -> Callable[[], Prepared]:
        """Frees the slot for the next one; calling the answer gives `task`'s packet, or raises
        what preparing it raised."""
        if self._pending is not None and self._pending[0] == task:
            _, future = self._pending
            self._pending = None
            return future.result
        return lambda: self._prepare(task)


def ledger_path(workspace: str | os.PathLike[str]) -> Path:
    return Path(workspace) / "state" / "wave_ledger.json"


def read_ledger(workspace: str | os.PathLike[str]) -> WaveLedger:
    data = read_json(ledger_path(workspace), None)
    return WaveLedger() if data is None else WaveLedger.from_json(data)


def record_entry(
    workspace: str | os.PathLike[str], fn_id: str, entry: LedgerEntry, refuted: str = ""
) -> None:
    """Add or renew one function's outcome, safe beside other processes.

    A match whose source is saved is only replaced by another match, or if that source, given by
    its hash, was `refuted`: a wave that could not look at it knows nothing against it."""

    def add(data: Any) -> Any:
        ledger = WaveLedger() if data is None else WaveLedger.from_json(data)
        old = ledger.functions.get(fn_id)
        if old and old.is_match and not entry.is_match and old.source_sha256 not in ("", refuted):
            return ledger.to_json()
        return replace(ledger, functions={**ledger.functions, fn_id: entry}).to_json()

    atomic_update_json(ledger_path(workspace), add)
