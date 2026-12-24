"""What a unit's assembly listing says that its object does not: how long the variables are.

An object gives its symbols no sizes, so a variable seems to reach up to the next one. MSVC 6 keeps the
place in `.bss` of a `static` that nothing refers to, but not its name: that place then seems to be the
end of the variable ahead of it, and a reference that leads there seems to stay inside.
"""
from __future__ import annotations

import dataclasses
import re
from pathlib import Path

from matching.multi_ver import CompileJob
from projects.msvc_target import steady_name
from symbols.map_reader import MSVC_NAME

_APART = "/Ob0"  # puts no function into another
_LISTING = "work.asm"
_UNITS = {"DB": 1, "DW": 2, "DD": 4, "DF": 6, "DQ": 8, "DT": 10}
_EMPTY = re.compile(rf"^({MSVC_NAME})\s+(D[BWDFQT])\s+([0-9A-Fa-f]+)H DUP \(\?\)", re.MULTILINE)


def apart_job(job: CompileJob) -> CompileJob:
    """The same compile with every function on its own, and with a listing."""
    more = (_APART, rf"/Fa{{tmp}}\{_LISTING}")
    flags = tuple(one for flag in job.flags for one in ((*more, flag) if flag == "/c" else (flag,)))
    return dataclasses.replace(job, flags=flags)


def listed_sizes(folder: Path) -> dict[str, int]:
    """{variable without a value: its size}, by the listing in a compile's folder, if there is one."""
    path = folder / _LISTING
    if not path.is_file():
        return {}
    rows = _EMPTY.findall(path.read_bytes().decode("latin-1"))
    return {steady_name(name): _UNITS[unit] * int(count, 16) for name, unit, count in rows}
