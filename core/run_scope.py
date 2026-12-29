"""What runs of the planted faults share with the rest of the machine: temp folders and patience.

The folders of `short_temp_dir` lie in one place for all users of the host. The same plants of another
checkout would wait for each other's folder and give up after 30 s, and a compiler that has the
processor for itself elsewhere may need minutes where several suites run at once.
"""
from __future__ import annotations

import math
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

TEMP_SCOPE = "DP_TEMP_SCOPE"  # goes into the key of every temp folder of a run and its children
COMPILER_TIMEOUT = "DP_COMPILER_TIMEOUT_S"  # the least that a compiler is given where a job says nothing
PLANT_TIMEOUT_S = 180.0
MAX_COMPILER_TIMEOUT_S = 86400.0  # subprocess waits in milliseconds on Windows
_PLANT_DEPTH = 0


def is_plant_run() -> bool:
    """True inside `plant_run()` or a child process launched under a `plants:` temp scope."""
    return _PLANT_DEPTH > 0 or os.environ.get(TEMP_SCOPE, "").startswith("plants:")


def own_key(name: str) -> str:
    """The key of a folder that no other checkout and no other process has."""
    return f"{name}:{Path(__file__).resolve()}:{os.getpid()}"


def compiler_timeout(usual_s: float = 60.0) -> float:
    """How long a compiler may take: `usual_s`, or longer if the environment says so."""
    try:
        asked = float(os.environ.get(COMPILER_TIMEOUT, ""))
    except ValueError:
        return usual_s
    if not math.isfinite(asked) or asked <= 0:
        return usual_s
    return min(max(usual_s, asked), MAX_COMPILER_TIMEOUT_S)


@contextmanager
def plant_run() -> Iterator[None]:
    """Around a `--plant` command: its temp folders are its own, and its compilers may be slow. What
    the caller has set already stays."""
    global _PLANT_DEPTH
    given = {TEMP_SCOPE: own_key("plants"), COMPILER_TIMEOUT: f"{PLANT_TIMEOUT_S:g}"}
    added = {name: value for name, value in given.items() if not os.environ.get(name)}
    os.environ.update(added)
    _PLANT_DEPTH += 1
    try:
        yield
    finally:
        _PLANT_DEPTH -= 1
        for name in added:
            os.environ.pop(name, None)
