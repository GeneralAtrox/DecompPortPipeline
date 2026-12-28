"""Diff Doctor: says which compiler quirk a near miss looks like, and rewrites the source for it.

Everything is rules and compiling: no model is asked, so a run costs no tokens. A rewrite is only
ever a proposal. The bytes and relocations of the function, compiled alone, decide.
"""
from __future__ import annotations

import re
import time
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Protocol

from core.schema import FastVerifyResult
from matching.cxx_source import SourceError
from matching.cxx_types import TypedFunction
from matching.doctor_evidence import Evidence
from matching.doctor_rules_msvc7 import LTCG_RULE, MODERN_RULES
from matching.doctor_rules_ppc import PPC_RULES
from matching.doctor_rules_x86 import X86_RULES, Rule
from matching.symbol_names import find_function
from matching.variant_compile import (
    Backend,
    CompileFn,
    FunctionBackend,
    MatchGoal,
    VariantResult,
    check_source,
    judge_alone,
)

_PACKS = {("x86_32", "msvc"): X86_RULES, ("x86_32", "icc"): X86_RULES, ("ppc_32_be", "mwcc"): PPC_RULES}
PER_SHAPE = 48
DEADLINE_S = 45.0


@dataclass(frozen=True)
class DiffDiagnosis:
    shape: str
    confidence: float
    evidence: str


@dataclass(frozen=True)
class RewriteCandidate:
    source: str
    shape: str
    confidence: float


class Judge(Protocol):
    """Gives verdicts on sources; `BatchCompiler` is one that needs few compiler runs."""

    def judge(self, sources: Sequence[str], stop_at_match: bool = False) -> list[VariantResult]: ...


@dataclass
class SingleJudge:
    """One compiler run for each source."""

    backend: Backend
    goal: MatchGoal

    def judge(self, sources: Sequence[str], stop_at_match: bool = False) -> list[VariantResult]:
        found = []
        for source in sources:
            found.append(judge_alone(self.backend, self.goal, source))
            if stop_at_match and found[-1].verified:
                break
        return found


@dataclass(frozen=True)
class DoctorOutcome:
    """`closed_by` is the shape whose rewrite matched. `llm_tokens` is 0 by construction."""

    verified: bool
    source: str
    result: VariantResult
    diagnoses: tuple[DiffDiagnosis, ...] = ()
    closed_by: str | None = None
    tried: int = 0
    rounds: int = 0
    seconds: float = 0.0
    tried_results: tuple[VariantResult, ...] = ()
    llm_tokens: int = 0


def rules_for(arch: str, compiler: str, *, ltcg: bool = False) -> tuple[Rule, ...]:
    """The rules for a compiler such as `msvc6.5_sp5` or `mwcc_2.4.7`; none for one not covered."""
    compiler = compiler.lower()
    if arch in ("ppc_xenon_be", "ppc_32_be") and compiler.startswith(("x360_", "xenon_", "msvc_xenon")):
        return MODERN_RULES
    if arch in ("mips_32_le", "mips_r5900") and compiler.startswith("mwps2_"):
        return tuple(r for r in PPC_RULES if r.shape in {"reg-swap", "exit-order", "r_store_via_ref", "minmax"})
    version = re.match(r"msvc(\d+)", compiler)
    if arch in ("x86_32", "x86_64") and version and int(version[1]) >= 7:
        base = X86_RULES if arch == "x86_32" else ()
        extra = (LTCG_RULE,) if ltcg and arch == "x86_32" else ()
        return base + MODERN_RULES + extra
    for (its_arch, family), rules in _PACKS.items():
        if arch == its_arch and compiler.startswith(family):
            return rules
    return ()


def classify_diff(
    result: FastVerifyResult, source: str, *, arch: str, compiler: str, function: str | None = None,
    ltcg: bool = False,
) -> list[DiffDiagnosis]:
    """What the difference looks like, the likeliest first. Empty for a match."""
    check_source(source)
    if result.verified:
        return []
    fn, seen = find_function(source, function or result.symbol_id), Evidence(result)
    found = []
    for rule in rules_for(arch, compiler, ltcg=ltcg):
        if finding := rule.test(seen, fn):
            found.append(DiffDiagnosis(rule.shape, *finding))
    return sorted(found, key=lambda one: -one.confidence)


def propose_rewrites(
    source: str, diagnoses: Iterable[DiffDiagnosis], *, arch: str, compiler: str,
    function: str, per_shape: int = PER_SHAPE, ltcg: bool = False,
) -> list[RewriteCandidate]:  # fmt: skip
    """The rewrites that answer the diagnoses, in their order, without duplicates."""
    check_source(source)
    fn = find_function(source, function)
    rules = {rule.shape: rule for rule in rules_for(arch, compiler, ltcg=ltcg)}
    seen, found = {_spelling(fn)}, []
    for diagnosis in diagnoses:
        rule = rules.get(diagnosis.shape)
        if rule is None:
            raise ValueError(f"no rule for {diagnosis.shape!r} on {arch} with {compiler}")
        for text in _limited(variants(fn, rule, seen), per_shape):
            found.append(RewriteCandidate(text, diagnosis.shape, diagnosis.confidence))
    return found


def _limited(texts: Iterator[str], limit: int) -> Iterator[str]:
    yield from (text for _, text in zip(range(limit), texts))


def _spelling(fn: TypedFunction) -> tuple[str, ...]:
    return tuple(token.text for token in fn.toks)


def variants(fn: TypedFunction, rule: Rule, seen: set[tuple[str, ...]]) -> Iterator[str]:
    """The texts that a rule makes of a function: only readable ones, and each only once."""
    name = "::".join((*fn.scope, fn.name))
    for edits in rule.rewrite(fn):
        text = fn.with_edits(edits)
        if text is None:
            continue
        try:
            changed = TypedFunction(text, name)
            changed.body  # its statements can be read
        except SourceError:
            continue
        if (spelling := _spelling(changed)) not in seen:
            seen.add(spelling)
            yield text


def run_doctor(
    source: str, target: MatchGoal, compile_fn: Backend | CompileFn | None, *, arch: str,
    compiler: str, judge: Judge | None = None, first: VariantResult | None = None,
    max_rounds: int = 3, beam: int = 2, max_variants: int = 600, deadline_s: float = DEADLINE_S,
    ltcg: bool = False,
) -> DoctorOutcome:  # fmt: skip
    """Diagnose, rewrite and compile until the function matches or nothing helps any more.

    Each round starts from the variants that came closest. Give a `judge` such as `BatchCompiler`
    to compile many variants at once, and `first` where the source's own result is known.
    """
    started = time.perf_counter()
    check_source(source)
    backend = FunctionBackend(compile_fn) if callable(compile_fn) else compile_fn
    if first is None or judge is None:
        if backend is None:
            raise ValueError("run_doctor needs a compiler, or a judge and the first result")
        first = first or judge_alone(backend, target, source)
        judge = judge or SingleJudge(backend, target)
    tried: list[VariantResult] = []
    shapes: dict[str, str] = {}
    all_found: list[DiffDiagnosis] = []

    def outcome(result: VariantResult, rounds: int) -> DoctorOutcome:
        return DoctorOutcome(
            result.verified, result.source, result, tuple(all_found), shapes.get(result.source),
            len(tried), rounds, time.perf_counter() - started, tuple(tried),
        )  # fmt: skip

    if first.verified or first.report is None:
        return outcome(first, 0)
    front, best, known = [first], first, {source}
    for number in range(1, max_rounds + 1):
        wave: list[RewriteCandidate] = []
        for result in front:
            name = getattr(judge, "function", None) or target.symbol
            found = classify_diff(
                result.report, result.source, arch=arch, compiler=compiler, function=name, ltcg=ltcg
            )
            all_found += [one for one in found if number == 1]
            wave += propose_rewrites(
                result.source, found, arch=arch, compiler=compiler, function=name, ltcg=ltcg
            )
        wave = [one for one in wave if one.source not in known][: max_variants - len(tried)]
        for one in wave:
            known.add(one.source)
            shapes.setdefault(one.source, one.shape)
        results = []
        for start in range(0, len(wave), 16):
            if time.perf_counter() - started > deadline_s:
                break
            part = [one.source for one in wave[start : start + 16]]
            results += judge.judge(part, stop_at_match=True)
            if any(result.verified for result in results):
                break
        tried += results
        if winner := next((result for result in results if result.verified), None):
            return outcome(winner, number)
        ranked = sorted((r for r in results if r.report), key=lambda r: -r.ratio)
        front = [r for r in ranked if r.ratio >= best.ratio][:beam]
        if not front or time.perf_counter() - started > deadline_s:
            return outcome(best, number)
        best = max(best, front[0], key=lambda r: r.ratio)
    return outcome(best, max_rounds)
