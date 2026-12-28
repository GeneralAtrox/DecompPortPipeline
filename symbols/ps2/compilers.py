"""Which compiler made each function of a PlayStation 2 program: Metrowerks', or Sony's GCC.

Two signs decide it, both measured on builds with symbols. Metrowerks saves the registers that a
function must keep with `sq` and starts every function at a multiple of 16; GCC saves them with
`sd` and starts at a multiple of 8. A function that shows neither takes the compiler of its
neighbours, since the linker keeps the functions of an object together, if both sides agree. One
function with `sq` amid GCC's may be assembler of a library, so it stays unknown.
"""
from __future__ import annotations

from collections import Counter
from typing import Iterable, NamedTuple

from formats.ps2 import Ps2Part, Ps2Program
from symbols.ps2.functions import Ps2Function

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
    signed = [at for at, maker in enumerate(own) if maker and maker.compiler != UNKNOWN]
    for left, at, right in zip(signed, signed[1:], signed[2:]):
        if own[at].compiler == METROWERKS and own[left].compiler == own[right].compiler == GCC:
            own[at] = Maker(UNKNOWN, "saves with sq amid GCC's")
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


def all_makers(program: Ps2Program, functions: Iterable[Ps2Function]) -> dict[tuple[str, int], Maker]:
    functions = list(functions)
    return {(part.name, va): made for part in program.parts for va, made in makers(part, functions).items()}


def lowest_cases(functions: Iterable[Ps2Function], made: dict[tuple[str, int], Maker]) -> Counter:
    """How the lowest case of a `switch` is taken away, as (compiler, "addi" or "addiu"). GCC always
    writes the second; Metrowerks' compiler changed from the first to it."""
    count: Counter = Counter()
    for function in functions:
        for table in function.tables:
            if table.lowest:
                kind = "addi" if table.lowest >> 26 == _ADDI else "addiu"
                count[made[function.part, function.start].compiler, kind] += 1
    return count


def copies(program: Ps2Program, functions: Iterable[Ps2Function], made: dict[tuple[str, int], Maker]) -> Counter:
    """How many of Metrowerks' functions copy registers with `paddub`, and how many with `daddu`."""
    count: Counter = Counter()
    for function in functions:
        if made[function.part, function.start].compiler == METROWERKS:
            words = program.part(function.part).words(function.start, function.end)
            count["paddub"] += any(word >> 26 == 28 and word & 0x7FF == 0x628 for word in words)
            count["daddu"] += any(word >> 26 == 0 and word & 0x3F == 0x2D and not word >> 16 & 31 for word in words)
    return count


def dating(lowest: Counter, copied: Counter) -> list[str]:
    """What the two signs say about the version of the Metrowerks compiler. Tried with the compilers
    that run without a licence: 2.3 of 1999 copies with `paddub`, 3.0 of November 2001 to September
    2002 with `daddu`, and all of them write `addi`. That `addiu` came around May 2003 is what
    others report of later builds, which was not tried."""
    old, new = lowest[METROWERKS, "addi"], lowest[METROWERKS, "addiu"]
    said = []
    if old and new:
        said.append(f"code of two versions: {old} switches with addi and {new} with addiu")
    elif old:
        said.append(f"before May 2003: {old} switches with addi, none with addiu")
    elif new:
        said.append(f"after about May 2003: {new} switches with addiu, none with addi")
    else:
        said.append("no switch whose lowest case would tell the version")
    if copied["paddub"] > 8:
        said.append(f"{copied['paddub']} functions from before 3.0, which copy registers with paddub")
    return said
