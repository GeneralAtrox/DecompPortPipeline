"""Long work that is all Python, shared by several processes: threads would only wait for each
other's turn in the interpreter."""
from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from contextlib import ExitStack
from pathlib import Path
from typing import TypeVar

import psutil

from core.config import load_config
from core.worker.sandbox_exec import heavy_slot
from core.ram_brake import RamBrake, format_ram_pressure

CONFIG = Path(__file__).resolve().parents[1] / "config.json"
_WORKER_BYTES = 512 << 20  # one takes about 300 MB with a program of 30,000 functions

Result = TypeVar("Result")


def _workers(count: int) -> int:
    """As many as the free RAM holds without coming to the limit of the RAM brake."""
    if not count:
        return 0
    config = load_config(CONFIG)
    capacity = 0

    def pressure() -> float:
        # Even just below the threshold, the next worker must fit in the remaining room.
        nonlocal capacity
        ram = psutil.virtual_memory()
        room = ram.available - ram.total * (100 - config.ram_brake_pct) // 100
        capacity = room // _WORKER_BYTES
        used = 100 * (ram.total - ram.available) / ram.total
        return max(used, config.ram_brake_pct) if capacity < 1 else used

    RamBrake(config.ram_brake_pct, pressure, diagnostic=format_ram_pressure).admit()
    return min(config.worker_limits.get("compile", 4), count, capacity)


def share(
    function: Callable[..., Result], rows: Sequence[tuple], *, is_long: bool
) -> Iterator[Result]:
    """`function` of each row's values, in the order of `rows`. It has to be one that a module holds
    by name. Without `is_long` nothing is worth the start of a process."""
    if not rows:
        return
    brake = RamBrake(load_config(CONFIG).ram_brake_pct)
    done = 0
    workers = _workers(len(rows)) if is_long and len(rows) > 1 else 1
    with ExitStack() as stack:
        if workers > 1:
            try:
                stack.enter_context(heavy_slot(timeout=0))
            except TimeoutError:
                workers = 1
            else:
                # Reserve room for the parent and serialization as well as the children.
                ram, swap = psutil.virtual_memory(), psutil.swap_memory()
                room = ram.available - ram.total * (100 - load_config(CONFIG).ram_brake_pct) // 100
                if swap.total:
                    room = min(room, swap.free)
                workers = min(workers, room // _WORKER_BYTES - 1)
        if workers > 1:
            pending = deque()
            try:
                with ProcessPoolExecutor(workers) as pool:
                    for row in rows:
                        if len(pending) == workers:
                            yield pending.popleft().result()
                            done += 1
                        if not brake.is_clear():
                            break
                        pending.append(pool.submit(function, *row))
                    for future in pending:
                        yield future.result()
                        done += 1
            except BrokenProcessPool:
                # A broken pool may already have delivered a prefix. Retry only unseen rows.
                pass
    for index in range(done, len(rows)):
        brake.admit()
        yield function(*rows[index])
