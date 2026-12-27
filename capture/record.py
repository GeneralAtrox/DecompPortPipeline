"""Clones on a steady beat, stored by a second thread so that a slow disk does not delay the next one."""
from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass

from capture.changes import ChangeFinder, Changes
from capture.process import CaptureError, Target
from capture.store import Recorder

# Each one that waits holds the pages that changed; the first holds all of them.
_MAX_WAITING = 4


@dataclass(frozen=True)
class _Look:
    at: float
    pause_ms: float
    changes: Changes


class _Storer(threading.Thread):
    def __init__(self, recorder: Recorder) -> None:
        super().__init__(daemon=True)
        self._recorder = recorder
        self.looks: queue.Queue[_Look | None] = queue.Queue(_MAX_WAITING)
        self.error: Exception | None = None

    def run(self) -> None:
        while (look := self.looks.get()) is not None:
            if self.error is None:
                try:
                    self._recorder.add(look.at, look.pause_ms, look.changes)
                except Exception as error:  # reported by `record`; the queue must still empty
                    self.error = error


def _look(target: Target, finder: ChangeFinder, started: float, graphics: bool) -> _Look:
    with target.clone() as clone:
        changes = finder.look(clone.writable(graphics), clone.read_into)
        return _Look(clone.taken_at - started, clone.seconds * 1000, changes)


def record(target: Target, recorder: Recorder, every: float, seconds: float, max_bytes: int,
           graphics: bool = False) -> str:  # fmt: skip
    """Snapshots until the time or the space is used up or the program ends; returns a summary."""
    started = due = time.perf_counter()
    storer = _Storer(recorder)
    storer.start()
    pauses: list[float] = []
    finder = ChangeFinder()
    skipped, reason = 0, "time is up"
    try:
        while time.perf_counter() - started < seconds and storer.error is None:
            if recorder.stored > max_bytes:
                reason = "the size limit was reached"
                break
            if storer.looks.full():
                skipped += 1
            else:
                try:
                    look = _look(target, finder, started, graphics)
                except CaptureError:
                    if target.is_running() or not pauses:
                        raise
                    reason = "the program ended"
                    break
                pauses.append(look.pause_ms)
                storer.looks.put(look)
            due = max(due + every, time.perf_counter() + 0.001)
            time.sleep(max(0.0, due - time.perf_counter()))
        took = time.perf_counter() - started
    finally:
        storer.looks.put(None)
        storer.join()
        finder.close()
    if storer.error is not None:
        raise storer.error
    pauses.sort()
    return (f"{recorder.count} snapshots in {took:.1f} s, {recorder.stored / (1 << 20):.1f} MB, "
            f"{skipped} skipped while storing; clone call {pauses[len(pauses) // 2]:.1f} ms median, "
            f"{pauses[-1]:.1f} ms longest; {reason}")  # fmt: skip
