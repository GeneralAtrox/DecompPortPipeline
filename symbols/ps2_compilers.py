"""Which compiler made each function of a PlayStation 2 program: Metrowerks', or Sony's GCC.

Two signs decide it, both measured on builds with symbols. Metrowerks saves the registers that a
function must keep with `sq` and starts every function at a multiple of 16; GCC saves them with
`sd` and starts at a multiple of 8. A function that shows neither takes the compiler of its
neighbours, since the linker keeps the functions of an object together, if both sides agree.
"""
from __future__ import annotations

from collections import Counter
from typing import Iterable, NamedTuple

from formats.ps2 import Ps2Part
from symbols.ps2_functions import Ps2Function

METROWERKS, GCC, UNKNOWN = "metrowerks", "gcc", "unknown"
SAVE_SQ, SAVE_SD, ODD_START, NEIGHBOURS = "saves with sq", "saves with sd", "starts at 8 of 16", "neighbours"
_KEPT = range(16, 24)
_ADDI = 8


class Maker(NamedTuple):
    compiler: str
    evidence: str


def _own(part: Ps2Part, function: Ps2Function) -> Maker | None:
    signs = set()
    for word in part.words(function.start, function.end):
        if word >> 21 & 31 == 29 and word >> 16 & 31 in _KEPT:
            signs |= {SAVE_SD} if word >> 26 == 63 else {SAVE_SQ} if word >> 26 == 31 else set()
    if function.start % 16:
        signs.add(ODD_START)
    if SAVE_SQ in signs:
        return Maker(METROWERKS, SAVE_SQ) if len(signs) == 1 else Maker(UNKNOWN, "signs of both compilers")
    return Maker(GCC, ", ".join(sorted(signs))) if signs else None


def makers(part: Ps2Part, functions: Iterable[Ps2Function]) -> dict[int, Maker]:
    """The compiler of each function of one part, by its start."""
    order = sorted((f for f in functions if f.part == part.name), key=lambda f: f.start)
    own = [_own(part, function) for function in order]
    clear = [maker.compiler if maker and maker.compiler != UNKNOWN else "" for maker in own]
    before, after, last = [""] * len(own), [""] * len(own), ""
    for at, compiler in enumerate(clear):
        last = before[at] = compiler or last
    last = ""
    for at in range(len(clear) - 1, -1, -1):
        last = after[at] = clear[at] or last
    found = {}
    for at, function in enumerate(order):
        found[function.start] = own[at] or (  # fmt: skip
            Maker(before[at], NEIGHBOURS) if before[at] and before[at] == after[at]
            else Maker(UNKNOWN, "between two compilers")
        )
    return found


def lowest_cases(functions: Iterable[Ps2Function], made: dict[tuple[str, int], Maker]) -> Counter:
    """How the lowest case of a `switch` is taken away, as (compiler, "addi" or "addiu"): a sign of
    the version of the Metrowerks compiler, which changed from the first to the second."""
    count: Counter = Counter()
    for function in functions:
        for table in function.tables:
            if table.lowest:
                kind = "addi" if table.lowest >> 26 == _ADDI else "addiu"
                count[made[function.part, function.start].compiler, kind] += 1
    return count
