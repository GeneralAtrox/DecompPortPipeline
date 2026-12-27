"""Clones on a steady beat, stored by a second thread so that a slow disk does not delay the next one."""
from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass

from capture.process import CaptureError, Target
from capture.store import Recorder

# Each copy that waits is as large as the program's writable memory.
_MAX_WAITING = 2


@dataclass(frozen=True)
class _Copy:
    at: float
    pause_ms: float
    memory: list[tuple[int, bytearray]]


class _Storer(threading.Thread):
    def __init__(self, recorder: Recorder) -> None:
        super().__init__(daemon=True)
        self._recorder = recorder
        self.copies: queue.Queue[_Copy | None] = queue.Queue(_MAX_WAITING)
        self.error: Exception | None = None

    def run(self) -> None:
        while (copy := self.copies.get()) is not None:
            if self.error is None:
                try:
                    self._recorder.add(copy.at, copy.pause_ms, copy.memory)
                except Exception as error:  # reported by `record`; the queue must still empty
                    self.error = error


def _copy(target: Target, started: float) -> _Copy:
    with target.clone() as clone:
        return _Copy(clone.taken_at - started, clone.seconds * 1000, clone.read_writable())


def record(target: Target, recorder: Recorder, every: float, seconds: float, max_bytes: int) -> str:
    """Snapshots until the time or the space is used up or the program ends; returns a summary."""
    started = due = time.perf_counter()
    storer = _Storer(recorder)
    storer.start()
    pauses: list[float] = []
    skipped, reason = 0, "time is up"
    try:
        while time.perf_counter() - started < seconds and storer.error is None:
            if recorder.stored > max_bytes:
                reason = "the size limit was reached"
                break
            if storer.copies.full():
                skipped += 1
            else:
                try:
                    copy = _copy(target, started)
                except CaptureError:
                    if target.is_running() or not pauses:
                        raise
                    reason = "the program ended"
                    break
                pauses.append(copy.pause_ms)
                storer.copies.put(copy)
            due = max(due + every, time.perf_counter() + 0.001)
            time.sleep(max(0.0, due - time.perf_counter()))
        took = time.perf_counter() - started
    finally:
        storer.copies.put(None)
        storer.join()
    if storer.error is not None:
        raise storer.error
    pauses.sort()
    return (f"{recorder.count} snapshots in {took:.1f} s, {recorder.stored / (1 << 20):.1f} MB, "
            f"{skipped} skipped while storing; clone call {pauses[len(pauses) // 2]:.1f} ms median, "
            f"{pauses[-1]:.1f} ms longest; {reason}")  # fmt: skip
