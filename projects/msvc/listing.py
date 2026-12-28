"""What a unit's assembly listings say that its object does not: how long the variables are, and which
of a function's own each instruction uses (see `msvc_locals`).

An object gives its symbols no sizes, so a variable seems to reach up to the next one. MSVC 6 keeps the
place in `.bss` of a `static` that nothing refers to, but not its name: that place then seems to be the
end of the variable ahead of it, and a reference that leads there seems to stay inside.
"""
from __future__ import annotations

import dataclasses
import re
from pathlib import Path

from matching.multi_ver import CompileJob
from projects.msvc.target import steady_name
from symbols.readers.map import MSVC_NAME

_APART = "/Ob0"  # puts no function into another
_LISTING = "work.asm"
_UNITS = {"DB": 1, "DW": 2, "DD": 4, "DF": 6, "DQ": 8, "DT": 10}
_EMPTY = re.compile(rf"^({MSVC_NAME})\s+(D[BWDFQT])\s+([0-9A-Fa-f]+)H DUP \(\?\)", re.MULTILINE)


def apart_job(job: CompileJob) -> CompileJob:
    """The same compile with every function on its own, and with a listing."""
    return _with_flags(job, _APART, rf"/Fa{{tmp}}\{_LISTING}")


def code_job(job: CompileJob) -> CompileJob:
    """The same compile with a listing that also has the bytes of the code."""
    return _with_flags(job, "/FAc", rf"/Fa{{tmp}}\{_LISTING}")


def types_job(job: CompileJob) -> CompileJob:
    """The same compile with the types of all variables in its object."""
    others = tuple(one for one in job.flags if one not in ("/Zi", "/ZI"))
    return _with_flags(dataclasses.replace(job, flags=others), "/Z7")


def _with_flags(job: CompileJob, *more: str) -> CompileJob:
    flags = tuple(one for flag in job.flags for one in ((*more, flag) if flag == "/c" else (flag,)))
    return dataclasses.replace(job, flags=flags)


def listing_in(folder: Path) -> str:
    """The listing in a compile's folder. Empty if there is none."""
    path = folder / _LISTING
    return path.read_bytes().decode("latin-1") if path.is_file() else ""


def listed_sizes(listing: str) -> dict[str, int]:
    """{variable without a value: its size}"""
    rows = _EMPTY.findall(listing)
    return {steady_name(name): _UNITS[unit] * int(count, 16) for name, unit, count in rows}
