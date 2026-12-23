"""Mode B: every function of a unit has the original's bytes and references, but something outside
the source keeps the unit out of the linked program.

It is a lesser result than Mode A, so it is not a choice. It takes the name of what stands in the
way, the proof of it, and a check that it does stand there: a compiler that nobody has, or a unit
that the linker puts at another place.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Literal, Mapping, Sequence

from compilers.catalogue import CATALOGUE
from core.codec import Record
from core.schema import SliceRecord
from matching.fast_verify import VerifyReport, verify_slice

_EMPTY_WORDS = re.compile(
    r"\W*(?:unknown|todo|tbd|n/?a|none|hard|too hard|does(?: no|n')t match|not matching|later|\?+)\W*",
    re.IGNORECASE,
)
MIN_EVIDENCE = 12
_UNIT = re.compile(r"[\w.+-]+(?:[/\\][\w.+ -]+)*")


@dataclass(frozen=True)
class BlockerProvenance(Record):
    """Why `unit` cannot be linked. For a `compiler_gap`, `reason` is the id of the compiler that
    built the original, such as `msvc6.0_rtm_sp3`. For a `link_order` it says which order the
    original has. `evidence` is what shows it: a fingerprint, a map's lines, a linker's message."""

    kind: Literal["compiler_gap", "link_order"]
    unit: str
    reason: str
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class ObjectPair:
    """One function in one build: the original's slice and that of the compiled source."""

    target: SliceRecord
    compiled: SliceRecord


@dataclass(frozen=True)
class ModeBVerdict:
    accepted: bool
    reasons: tuple[str, ...]
    reports: Mapping[tuple[str, str], VerifyReport]  # (build, function)
    provenance: BlockerProvenance | None


def provenance_problem(
    unit: str, found: BlockerProvenance | None, is_available: Callable[[str], bool]
) -> str | None:
    """Why the reason given does not allow Mode B for `unit`, or None."""
    if found is None:
        return "no blocker_provenance: say what keeps the unit from being linked"
    if not _UNIT.fullmatch(found.unit) or _stem(found.unit) != _stem(unit):
        return f"the blocker_provenance is that of {found.unit!r}, not of {unit!r}"
    if not found.reason.strip() or _EMPTY_WORDS.fullmatch(found.reason):
        return f"the reason {found.reason!r} says nothing"
    if sum(len(text.strip()) for text in found.evidence) < MIN_EVIDENCE:
        return "there is no evidence for the reason"
    if found.kind == "compiler_gap":
        if found.reason not in CATALOGUE:
            return f"{found.reason!r} is no compiler of the catalogue"
        if is_available(found.reason):
            return f"{found.reason} is on this machine: compile with it, and link (Mode A)"
    return None


def _stem(unit: str) -> str:
    """`LHDLL` for a unit's whole path, so that two ways to write it are the same."""
    last = unit.replace("\\", "/").rstrip("/").rpartition("/")[2]
    return re.sub(r"\.(?:c|cc|cpp|cxx|o|obj)$", "", last, flags=re.IGNORECASE).casefold()


def judge_mode_b(
    unit: str,
    pairs: Sequence[ObjectPair],
    expected: Mapping[str, frozenset[str]],
    provenance: BlockerProvenance | None,
    is_available: Callable[[str], bool],
) -> ModeBVerdict:
    """`expected` are the functions of the unit in each build. All of them must be here and exact.

    `is_available` says whether a compiler can run on this machine, see `registry.is_available`."""
    reasons, reports = [], {}
    if problem := provenance_problem(unit, provenance, is_available):
        reasons.append(problem)
    for pair in pairs:
        place = pair.target.build_id, pair.target.symbol_id
        if place in reports:
            reasons.append(f"{place[1]} of {place[0]} is given twice")
        if pair.target.symbol_id not in expected.get(pair.target.build_id, ()):
            reasons.append(f"{place[1]} is no function of this unit in {place[0]}")
        report = reports[place] = verify_slice(pair.target, pair.compiled)
        if not (report.verified and report.exact_bytes and report.exact_relocs):
            what = "bytes" if not report.exact_bytes else "references"
            reasons.append(f"{place[1]} of {place[0]}: other {what} ({report.match_ratio:.1%})")
    wanted = {(build, name) for build, names in expected.items() for name in names}
    if not wanted:
        reasons.append("no function to prove")
    reasons += [f"{name} of {build} was not compared" for build, name in sorted(wanted - reports.keys())]
    return ModeBVerdict(not reasons, tuple(reasons), reports, provenance)
