"""Subtier 6D: the Doctor and the permuter on the first build, then the tie-break solver over all.

Only compilers are started, and no model is asked, so a run costs no tokens. What comes out is a
proposal: the caller's own check over every build decides.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass

from arch import ArchError
from core.schema import PAD_NAME, ChangeEvidence, HeaderChangeRequest
from formats import FormatError
from matching.cxx_source import SourceError
from matching.doctor.doctor import DEADLINE_S, run_doctor
from matching.doctor.evidence import Evidence
from matching.doctor.rules_mips import is_ee
from matching.multi_ver import CompileError
from matching.doctor.permuter import permute_near_miss
from matching.doctor.permuter_batch import DEFAULT_BATCH, BatchCompiler
from matching.symbol_names import find_function
from matching.doctor.tiebreak_solver import (
    BuildProbe, PaddingSite, SiblingGoal, eligible_backend, inline_sealed, is_mod64_sensitive,
    is_mod64_tie_compiler, solve_builds,
)
from matching.fast_verify import VerifyReport
from matching.variant_compile import Backend, MatchGoal, VariantResult

# What a source raises that does not compile, or that compiles to an object without the function or
# with code that can't be compared. The check says which; here there is only nothing to work from.
_NO_START = (CompileError, SourceError, FormatError, ArchError)
_CLASS = re.compile(r"\b(?:struct|class)\s+(\w+)\s*(?::[^;{}()]*)?\{")


@dataclass(frozen=True)
class BuildInput:
    build_id: str
    backend: Backend
    goal: MatchGoal


@dataclass(frozen=True)
class Proposal:
    """A source to check, or, with a `request`, the news that `source` matches every build once
    `padding` more declarations stand before the function's symbols.

    The padding itself is never in `source`. It proves how many declarations the headers lack, but
    dummies in a source are no match: the real ones have to be found.
    """

    source: str
    closed_by: str = ""
    padding: int = 0
    request: HeaderChangeRequest | None = None
    variants: int = 0
    invocations: int = 0

    def __post_init__(self) -> None:
        if PAD_NAME in self.source:
            raise SourceError("synthetic declarations cannot be proposed")


def doctor_round(source: str, build: BuildInput, *, arch: str, compiler: str) -> Proposal | None:
    """One round of the doctor's rewrites: what a near miss gets before a model is asked."""
    if PAD_NAME in source:
        return None
    is_msvc = compiler.startswith("msvc")
    before = build.backend.invocations
    try:
        batch = BatchCompiler(build.backend, build.goal, source, DEFAULT_BATCH, is_msvc)
        done = run_doctor(
            source, build.goal, None, arch=arch, compiler=compiler, judge=batch,
            first=batch.base_result, max_rounds=1,
        )  # fmt: skip
    except _NO_START:
        return None
    if done.source != source:
        reason = done.closed_by if is_ee(arch, compiler) and done.closed_by else "doctor"
        return Proposal(done.source, reason, variants=done.tried,
                        invocations=build.backend.invocations - before)
    return None


def proposals(
    source: str, builds: Sequence[BuildInput], *, arch: str, compiler: str,
    deadline_s: float = DEADLINE_S, unit: str = "", ltcg: bool = False,
    sibling_goals: Iterable[SiblingGoal] = (),
) -> Iterator[Proposal]:  # fmt: skip
    """Better sources, the cheapest first. Stop taking them once one is good in every build.

    The tie-break solver runs only if the caller asks for more. It starts from the source as it was
    given, and then from the closest variant: a search that only looks at one build may have left
    the right source for one that is wrong in the others.
    """
    if PAD_NAME in source:
        return
    first = builds[0]
    try:
        done = permute_near_miss(
            source, first.goal, first.backend, arch=arch, compiler=compiler, deadline_s=deadline_s
        )
    except _NO_START:
        return
    yield Proposal(done.source, done.closed_by or done.stage,
                   variants=getattr(done, "tried", 0), invocations=getattr(done, "invocations", 0))
    if getattr(done, "verified", False) or getattr(done.result, "verified", False):
        return
    if not is_mod64_tie_compiler(compiler, ltcg=ltcg):
        return
    if not all(eligible_backend(b.backend) for b in builds):
        return
    close = {}
    for one in (done.start, done.result):
        if one and (_is_tied(one) or _swapped_loads(one.report)):
            close[one.source] = None
    siblings = None
    for text in close:
        try:
            if not is_mod64_sensitive(text, first.backend, first.goal.symbol):
                continue
            probes = [BuildProbe(b.build_id, 0, b.backend, b.goal, inline_sealed(text, b.backend))
                      for b in builds]
            site = _site(text, builds, unit)
            if siblings is None:
                siblings = tuple(sibling_goals)
            found = solve_builds(probes, site, target_type=site.target_type or None,
                                 sibling_goals=_sibling_checks(probes, siblings, site.target_type))
        except _NO_START:
            continue
        if found.confirmed and found.padding:
            yield Proposal(text, "decl_count_window", found.padding, found.request)
            return


def _sibling_checks(probes, siblings, target_type):
    """Prefer the shared TU. In a single-function wave the sibling has its own lean header."""
    sources = {p.build_id: p.source for p in probes}
    checks = []
    for sibling in siblings:
        if not isinstance(sibling, BuildProbe):
            checks.append(sibling)
            continue
        symbol = sibling.goal.symbol
        try:
            find_function(sources[sibling.build_id], symbol)
        except SourceError:
            # A header that omits the edited type receives no extra declarations.
            if not target_type or find_function(sibling.source, symbol).class_body(target_type):
                checks.append(sibling)
        else:
            checks.append((sibling.build_id, sibling.goal))
    return checks


def _same_operations(report: VerifyReport, *, swapped: bool = False) -> bool:
    evidence = Evidence(report)
    # The mnemonic alone cannot distinguish e.g. add eax,8 from add eax,9.
    def operands(line):
        if swapped and line.references and line.is_load:
            # A linked absolute load shows the symbol's address where COFF shows [0].
            return re.sub(r"\[0x[\da-f]+\]", "[0]", line.operands)
        return line.operands

    def literals(lines):
        return Counter((line.mnemonic, tuple(re.findall(r"(?<!\w)-?\b(?:0x[\da-f]+|\d+)\b", operands(line))))
                       for line in lines)

    return (report.compiled_size == report.target_size and evidence.same_opcodes
            and literals(evidence.target) == literals(evidence.compiled))


def _is_tied(result: VariantResult | VerifyReport) -> bool:
    report = result.report if isinstance(result, VariantResult) else result
    return bool(report and report.exact_relocs and not report.reloc_mismatches
                and _same_operations(report))


def _swapped_loads(report: VerifyReport | None) -> bool:
    """VC6 and VC7 diagnostics also cover a reciprocal exchange of two global loads.
    The verifier reports both offsets as wrong. Never accept either as a match."""
    if not report or len(report.reloc_mismatches) != 2 or not _same_operations(report, swapped=True):
        return False
    pairs = [re.fullmatch(r"0x[\da-f]+: wrong symbol: refers to (\S+), target has (\S+)", msg)
             for msg in report.reloc_mismatches]
    rows = [row for row in Evidence(report).rows if row.shape == "reference"]
    return bool(pairs[0] and pairs[1] and pairs[0].groups() == pairs[1].groups()[::-1]
                and len(rows) == 2 and all(row.target and row.target.is_load and row.compiled
                                          and row.compiled.is_load for row in rows))


def _site(source: str, builds: Sequence[BuildInput], unit: str) -> PaddingSite:
    """Where the missing declarations belong: before the function's class, or for a function of no
    class before the first one that the source defines."""
    symbol = builds[0].goal.symbol
    source = inline_sealed(source, builds[0].backend)
    scope = find_function(source, symbol).scope
    first = _CLASS.search(source)
    target_type = scope[-1] if scope else first[1] if first else ""
    evidence = tuple(ChangeEvidence(b.build_id, f"{b.goal.va or 0:#x}") for b in builds)
    return PaddingSite(unit or symbol, symbol, target_type, evidence)
