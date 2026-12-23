"""Subtier 6D: the Doctor and the permuter on the first build, then the tie-break solver over all.

Only compilers are started, and no model is asked, so a run costs no tokens. What comes out is a
proposal: the caller's own check over every build decides.
"""
from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass

from matching.cxx_source import SourceError
from matching.doctor import DEADLINE_S
from matching.doctor_evidence import Evidence
from matching.multi_ver import CompileError
from matching.permuter import permute_near_miss
from matching.tiebreak_solver import BuildProbe, solve_builds, with_padding
from matching.variant_compile import Backend, MatchGoal


@dataclass(frozen=True)
class BuildInput:
    build_id: str
    backend: Backend
    goal: MatchGoal


def proposals(
    source: str, builds: Sequence[BuildInput], *, arch: str, compiler: str,
    deadline_s: float = DEADLINE_S,
) -> Iterator[str]:  # fmt: skip
    """Better sources, the cheapest first. Stop taking them once one is good in every build.

    The tie-break solver runs only if the caller asks for more and the closest source differs in
    no more than registers and order, which is what a number of declarations can change.
    """
    first = builds[0]
    try:
        done = permute_near_miss(
            source, first.goal, first.backend, arch=arch, compiler=compiler, deadline_s=deadline_s
        )
    except (CompileError, SourceError):
        return  # a source that does not compile gives no difference to work from
    yield done.source
    report = done.result.report
    if report is None or report.compiled_size != report.target_size:
        return
    if not (report.verified or Evidence(report).same_opcodes):
        return
    probes = [BuildProbe(b.build_id, 0, b.backend, b.goal, done.source) for b in builds]
    try:
        found = solve_builds(probes)
    except (CompileError, SourceError):
        return
    if found.confirmed and found.padding:
        yield with_padding(done.source, found.padding, first.goal.symbol)
