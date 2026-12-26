"""Long work that is all Python, shared by several processes: threads would only wait for each
other's turn in the interpreter."""
from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import TypeVar

import psutil

from core.config import load_config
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
    if is_long and (workers := _workers(len(rows))) > 1:
        pending = deque()
        with ProcessPoolExecutor(workers) as pool:
            for row in rows:
                if len(pending) == workers:
                    yield pending.popleft().result()
                brake.admit()
                pending.append(pool.submit(function, *row))
            for future in pending:
                yield future.result()
    else:
        for row in rows:
            brake.admit()
            yield function(*row)
