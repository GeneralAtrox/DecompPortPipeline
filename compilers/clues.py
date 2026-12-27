"""One observation about which compiler made some code, and how observations are combined."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Literal

from core.codec import Record, require
from core.schema import Mode

Family = Literal[
    "msvc", "msvc_xbox", "msvc_xenon", "icc", "mwcc", "mac_mwcc", "mwcc_ps2", "shc", "gnu_sh",
    "unknown",
]


@dataclass(frozen=True, slots=True)
class Clue:
    """`weight` is how far the clue alone settles the question, from 0 to 1."""

    compiler_id: str
    family: Family
    weight: float
    text: str


@dataclass(frozen=True)
class CompilerFingerprint(Record):
    """`mode_cap` is the best proof still possible when the compiler itself cannot be had;
    `compiler_gap_reason` says why. Both are None where nothing is missing.

    Only the verdict on a linked program has the last two: every compiler that its Rich header
    names, and the places where it keeps the addresses of variadic functions of DLLs."""

    compiler_id: str
    family: Family
    confidence: float
    evidence: tuple[str, ...] = ()
    mode_cap: Mode | None = None
    compiler_gap_reason: str | None = None
    linked: tuple[str, ...] | None = None
    variadic_imports: tuple[int, ...] | None = None

    def __post_init__(self) -> None:
        require(bool(self.compiler_id), "a fingerprint needs a compiler id")
        require(0.0 <= self.confidence <= 1.0, "confidence must be within 0..1")
        require(self.compiler_id == "unknown" or bool(self.evidence), "a verdict needs evidence")
        gap = self.compiler_gap_reason is not None
        require(gap == (self.mode_cap is not None), "mode_cap and its reason go together")


UNKNOWN = CompilerFingerprint("unknown", "unknown", 0.0)


def combine(clues: Iterable[Clue]) -> CompilerFingerprint:
    """The strongest clue decides, or a more precise one that it covers. Others that agree raise
    the confidence. One that names a different compiler lowers it, and an equally strong one
    leaves the question open."""
    ordered = sorted(clues, key=lambda clue: -clue.weight)
    if not ordered:
        return UNKNOWN
    best = ordered[0]
    for clue in ordered[1:]:
        if covers(best.compiler_id, clue.compiler_id):
            best = clue
    doubt, against = 1.0, 0.0
    for clue in ordered:
        if clue.compiler_id == best.compiler_id or covers(clue.compiler_id, best.compiler_id):
            doubt *= 1.0 - clue.weight * (1.0 if clue.compiler_id == best.compiler_id else 0.5)
        else:
            against = max(against, clue.weight)
    evidence = tuple(dict.fromkeys(clue.text for clue in ordered))
    if against >= best.weight:
        return CompilerFingerprint("unknown", "unknown", 0.0, evidence)
    confidence = round((1.0 - doubt) * (1.0 - against / 2), 4)
    return CompilerFingerprint(best.compiler_id, best.family, confidence, evidence)


def covers(wide: str, narrow: str) -> bool:
    """True where `wide` stands for several compilers and `narrow` is one of them: `msvc6.x` for
    `msvc6.5_sp5`, `msvc7.0+` for `msvc9.0`."""
    if wide == narrow:
        return False
    if wide.endswith("x"):
        return narrow.startswith(wide[:-1])
    if wide.endswith("+"):
        low, high = (re.match(r"([a-z]+)(\d+)\.", name) for name in (wide, narrow))
        return bool(low and high) and low[1] == high[1] and int(high[2]) >= int(low[2])
    return False
