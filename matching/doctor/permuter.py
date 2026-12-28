"""Search for a source that compiles to the target, many variants to a compiler run.

`compile_many_batch` judges given variants; `permute_near_miss` makes them itself, guided by the
Doctor. A match counts only once the source has been compiled alone and compared.
"""
from __future__ import annotations

import itertools
import time
from collections.abc import Sequence
from dataclasses import dataclass, replace

from matching.doctor.doctor import DEADLINE_S, run_doctor
from matching.doctor.permuter_batch import (
    DEFAULT_BATCH,
    BatchCompiler,
    BatchOutcome as BatchOutcome,
    compile_many_batch as compile_many_batch,
)
from matching.doctor.permuter_steerer import Steerer
from matching.variant_compile import Backend, MatchGoal, VariantResult, judge_alone

# Given together, so that one batch is compiled while another is compared.
BATCHES_AT_ONCE = 4


@dataclass(frozen=True)
class PermuteOutcome:
    verified: bool
    source: str
    result: VariantResult
    closed_by: str | None  # the shape of the last rewrite
    stage: str  # start, doctor, permuter or recheck; "none" if nothing matched
    tried: int
    invocations: int
    seconds: float
    isolated_because: str | None = None
    llm_tokens: int = 0
    start: VariantResult | None = None  # of the source as it was given


def permute_near_miss(
    source: str, goal: MatchGoal, backend: Backend, *, arch: str, compiler: str,
    batch_size: int = DEFAULT_BATCH, max_variants: int = 2000, beam: int = 4, depth: int = 3,
    deadline_s: float = DEADLINE_S, use_doctor: bool = True,
) -> PermuteOutcome:  # fmt: skip
    """The Doctor's rewrites first, then every rule's, then rewrites of the closest variants."""
    started, before = time.perf_counter(), backend.invocations
    batch = BatchCompiler(backend, goal, source, batch_size, compiler.startswith("msvc"))
    steerer = Steerer(batch.function or goal.symbol, arch, compiler)
    tried: list[VariantResult] = []

    def outcome(result: VariantResult, stage: str, shape: str | None = None) -> PermuteOutcome:
        return PermuteOutcome(
            result.verified, result.source, result, shape, stage if result.verified else "none",
            len(tried), backend.invocations - before, time.perf_counter() - started,
            batch.isolated_because, start=batch.base_result,
        )  # fmt: skip

    def is_over() -> bool:
        return time.perf_counter() - started > deadline_s or len(tried) >= max_variants

    base = batch.base_result
    if base.verified:
        return outcome(base, "start")
    if use_doctor:
        cured = run_doctor(
            source, goal, None, arch=arch, compiler=compiler, judge=batch, first=base,
            max_rounds=1, deadline_s=deadline_s / 2, max_variants=max_variants,
        )  # fmt: skip
        tried += cured.tried_results
        if cured.verified:
            return outcome(cured.result, "doctor", cured.closed_by)
    judged = {result.source for result in tried}
    front, best = [base], base
    for _ in range(depth):
        level: list[VariantResult] = []
        streams = [steerer.candidates(one.source, one.report) for one in front]
        turns = (text for texts in itertools.zip_longest(*streams) for text in texts if text)
        fresh = (text for text in turns if text not in judged)
        while not is_over():
            room = min(BATCHES_AT_ONCE * batch_size, max_variants - len(tried))
            if not (wave := list(itertools.islice(fresh, room))):
                break
            judged.update(wave)
            results = batch.judge(wave, stop_at_match=True)
            level += results
            tried += results
            if winner := next((one for one in results if one.verified), None):
                return outcome(winner, "permuter", steerer.shapes.get(winner.source))
        close = sorted((one for one in (*level, *tried) if one.report), key=lambda one: -one.ratio)
        front = list({one.source: one for one in close}.values())[:beam]
        best = max([best, *front], key=lambda one: one.ratio)
        if is_over() or not front:
            break
    for result in batch.recheck(sorted(tried, key=lambda one: -one.ratio)):
        if result.verified:
            return outcome(result, "recheck", steerer.shapes.get(result.source))
    return outcome(best, "none")


# --- the measured gain ------------------------------------------------------------------------


@dataclass(frozen=True)
class SpeedReport:
    """`speedup` counts everything that a batch adds: the copies beside the variants, second runs
    without the variants that do not compile, and the confirmation of every match. The first
    compile of the unchanged source is on both sides, since a search needs it either way. One batch
    is compared while the next is compiled, as in a search; one compiler runs at a time."""

    variants: int
    batch_size: int
    single_per_s: float
    batch_per_s: float
    parity: int  # variants with the same verdict and the same comparison in both
    matches: int
    disagreements: tuple[str, ...]

    @property
    def speedup(self) -> float:
        return self.batch_per_s / self.single_per_s


def measure_speedup(
    sources: Sequence[str], goal: MatchGoal, backend: Backend, *, base: str,
    batch_size: int = DEFAULT_BATCH, rounds: int = 3,
) -> SpeedReport:  # fmt: skip
    """The round with the median speedup. The verdicts must agree in every round: a variant that
    differs in any of them counts as differing."""
    found = [_one_round(sources, goal, backend, base, batch_size) for _ in range(rounds)]
    middle = sorted(found, key=lambda one: one.speedup)[len(found) // 2]
    differ = tuple(dict.fromkeys(source for one in found for source in one.disagreements))
    return replace(middle, parity=len(sources) - len(differ), disagreements=differ)


def _one_round(
    sources: Sequence[str], goal: MatchGoal, backend: Backend, base: str, batch_size: int
) -> SpeedReport:
    """Judge the same variants alone and in batches. The two take turns every few batches, so that
    whatever else slows the machine down slows both. Neither knows a verdict from before."""
    goal = replace(goal)
    alone, batched, chunk = [], [], BATCHES_AT_ONCE * batch_size
    judge_alone(backend, replace(goal), base)  # what only the first compile pays is on neither side
    started = time.perf_counter()
    judge_alone(backend, goal, base)
    between = time.perf_counter()
    batch = BatchCompiler(backend, replace(goal), base, batch_size)
    alone_s, batch_s = between - started, time.perf_counter() - between
    for start in range(0, len(sources), chunk):
        part = sources[start : start + chunk]
        started = time.perf_counter()
        alone += [judge_alone(backend, goal, source) for source in part]
        between = time.perf_counter()
        batched += batch.judge(part)
        alone_s += between - started
        batch_s += time.perf_counter() - between
    differ = [
        source for source, one, other in zip(sources, alone, batched)
        if _verdict(one) != _verdict(other)
    ]  # fmt: skip
    return SpeedReport(
        len(sources), batch_size, len(sources) / alone_s, len(sources) / batch_s,
        len(sources) - len(differ), sum(one.verified for one in alone), tuple(differ),
    )  # fmt: skip


def _verdict(result: VariantResult) -> tuple:
    report = result.report
    if report is None:
        return (False, "error")
    return (
        result.verified, report.exact_bytes, report.exact_relocs, report.compiled_size,
        round(report.match_ratio, 6), report.frame_delta, report.saved_reg_diff,
    )  # fmt: skip


def main() -> None:
    import argparse

    from matching.doctor.doctor_fixtures import SPEED_CASES, measure  # it needs this module

    parser = argparse.ArgumentParser(description="Measure what batches gain on the real MSVC 6.5.")
    parser.add_argument("--batch", type=int, action="append", help="4 to 16; may be repeated")
    parser.add_argument("--variants", type=int, default=160)
    args = parser.parse_args()
    for size, batch_size in itertools.product(SPEED_CASES, args.batch or [DEFAULT_BATCH]):
        speed = measure(size, batch_size, args.variants)
        print(
            f"{size} function, --batch {batch_size}: {speed.batch_per_s:.0f}/s against "
            f"{speed.single_per_s:.0f}/s alone, {speed.speedup:.1f}x; the same verdict for "
            f"{speed.parity} of {speed.variants}, {speed.matches} match",
            flush=True,
        )


if __name__ == "__main__":
    main()
