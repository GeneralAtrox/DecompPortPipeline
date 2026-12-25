"""Long work that is all Python, shared by several processes: threads would only wait for each
other's turn in the interpreter."""
from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import TypeVar

import psutil

from core.config import load_config

CONFIG = Path(__file__).resolve().parents[1] / "config.json"
_WORKER_BYTES = 512 << 20  # one takes about 300 MB with a program of 30,000 functions

Result = TypeVar("Result")


def _workers(count: int) -> int:
    """As many as the free RAM holds without coming to the limit of the RAM brake."""
    config, ram = load_config(CONFIG), psutil.virtual_memory()
    room = ram.available - ram.total * (100 - config.ram_brake_pct) // 100
    return min(config.worker_limits.get("compile", 4), count, room // _WORKER_BYTES)


def share(
    function: Callable[..., Result], rows: Sequence[tuple], *, is_long: bool
) -> Iterator[Result]:
    """`function` of each row's values, in the order of `rows`. It has to be one that a module holds
    by name. Without `is_long` nothing is worth the start of a process."""
    if is_long and (workers := _workers(len(rows))) > 1:
        with ProcessPoolExecutor(workers) as pool:
            yield from pool.map(function, *zip(*rows))
    else:
        yield from (function(*row) for row in rows)
