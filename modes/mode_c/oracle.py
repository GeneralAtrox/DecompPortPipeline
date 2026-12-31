"""Mode C: a function that behaves as the original does, for code whose bytes cannot be matched.

The original's own code is the oracle. A candidate is accepted when, over 48 vectors that the worker
may look at and 48 that it never sees, it returns the same, writes the same bytes and makes the same
calls; when these vectors reach nearly all of the original's blocks; when memory that nobody wrote
does not matter; and when no small wrong version of the candidate would have been accepted too.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Hashable, Literal, Protocol, Sequence

from modes.mode_c.mutants import EquivalentTag, Mutant, draw, tag_problems
from modes.mode_c.vectors import Trace, Vector, VectorError, check_vectors, difference

MIN_COVERAGE = 90  # percent of the blocks
MAX_MUTANTS = 16
MIN_KILLED = 1
_CHUNK = 16
# What a run finds in memory that nobody wrote. `painted` is a runner that always fills its stack
# with a pattern, and cannot be run with another one.
Fill = Literal["zero", "junk", "painted"]


class OracleError(RuntimeError):
    """The original could not be run, so nothing can be judged."""


class CandidateError(RuntimeError):
    """The candidate does not compile, or the oracle's own rules refuse it."""


class OracleBackend(Protocol):
    """Runs the original and a candidate. `identity` is the same for two sources that give the same
    code, and None where that cannot be said. Backends that can enumerate store instruction
    addresses may additionally supply stores() and record their execution in each Trace."""

    fills: tuple[Fill, ...]

    def vectors(self) -> Sequence[Vector]: ...

    def blocks(self) -> frozenset[int]: ...

    def reference(self, vectors: Sequence[Vector], fill: Fill) -> list[Trace]: ...

    def candidate(self, source: str, vectors: Sequence[Vector], fill: Fill) -> list[Trace]: ...

    def mutants(self, source: str) -> Sequence[Mutant]: ...

    def identity(self, source: str) -> Hashable | None: ...


@dataclass(frozen=True)
class Failure:
    group: Literal["dev", "hidden"]
    index: int
    text: str


@dataclass(frozen=True)
class OracleReport:
    """`failures` includes hidden vectors: give a worker only what `agent_view` returns."""

    accepted: bool
    reasons: tuple[str, ...]
    failures: tuple[Failure, ...] = ()
    blocks_hit: int = 0
    blocks_total: int = 0
    mutants: tuple[tuple[str, str], ...] = ()  # (id, killed | same code | tagged | survived)
    stores_hit: int = 0
    stores_total: int = 0

    def agent_view(self) -> dict:
        """The dev vectors alone, and whether the whole was accepted. It never says that a hidden
        vector failed, or which."""
        shown = [one for one in self.failures if one.group == "dev"]
        view = {
            "accepted": self.accepted,
            "dev_failing": [{"vector": one.index, "difference": one.text} for one in shown],
            "blocks": [self.blocks_hit, self.blocks_total],
        }
        if self.stores_total > 0:
            view["stores"] = [self.stores_hit, self.stores_total]
        return view


def allowed_uncovered(total: int) -> int:
    """A tenth of the blocks, and one block of a function that has three or more."""
    return max(total * (100 - MIN_COVERAGE) // 100, 1 if total >= 3 else 0)


def _compare(vectors: Sequence[Vector], wanted: Sequence[Trace], seen: Sequence[Trace]) -> list[Failure]:
    if not len(vectors) == len(wanted) == len(seen):
        raise OracleError(f"{len(vectors)} vectors, {len(wanted)} and {len(seen)} results")
    texts = map(difference, wanted, seen)
    return [Failure(v.group, v.index, text) for v, text in zip(vectors, texts) if text]


class _Judge:
    def __init__(self, backend: OracleBackend, source: str) -> None:
        self.backend, self.source = backend, source
        self.vectors = tuple(backend.vectors())
        check_vectors(self.vectors)
        if not set(backend.fills) & {"junk", "painted"}:
            raise OracleError("the oracle does not say what unwritten memory holds")
        self.wanted = {fill: backend.reference(self.vectors, fill) for fill in backend.fills}

    def original_problems(self) -> list[str]:
        """Runs of the original that did not end, or that depend on memory nobody wrote."""
        first, *others = self.backend.fills
        ended = [trace for trace in self.wanted[first] if trace.fault is None]
        if len(ended) != len(self.vectors):
            lost = next(trace.fault for trace in self.wanted[first] if trace.fault)
            return [f"the original did not end on {len(self.vectors) - len(ended)} vectors: {lost}"]
        for fill in others:
            if _compare(self.vectors, self.wanted[first], self.wanted[fill]):
                return ["the original itself reads memory that nobody wrote"]
        return []

    def coverage(self) -> tuple[int, int]:
        blocks = self.backend.blocks()
        hit = frozenset().union(*(trace.blocks for trace in self.wanted[self.backend.fills[0]]))
        return len(hit & blocks), len(blocks)

    def store_coverage(self) -> tuple[int, int]:
        stores = getattr(self.backend, "stores", None)
        expected = stores() if callable(stores) else frozenset()
        if not expected:
            return 0, 0
        hit = {va for runs in self.wanted.values() for trace in runs for va in trace.stores_hit}
        return len(hit & expected), len(expected)

    def failures(self) -> tuple[list[Failure], list[Failure]]:
        """Differences as such, and those that only junk in memory brings out."""
        first, *others = self.backend.fills
        plain = _compare(
            self.vectors, self.wanted[first], self.backend.candidate(self.source, self.vectors, first)
        )
        known = {(one.group, one.index) for one in plain}
        by_junk = [
            one
            for fill in others
            for one in _compare(
                self.vectors, self.wanted[fill], self.backend.candidate(self.source, self.vectors, fill)
            )
            if (one.group, one.index) not in known
        ]
        return plain, by_junk

    def _is_killed(self, mutant: Mutant) -> bool:
        for fill in self.backend.fills:
            for at in range(0, len(self.vectors), _CHUNK):
                part = self.vectors[at : at + _CHUNK]
                seen = self.backend.candidate(mutant.source, part, fill)
                if _compare(part, self.wanted[fill][at : at + _CHUNK], seen):
                    return True
        return False

    def mutants(self, tags: Sequence[EquivalentTag], seed: int, count: int) -> dict[str, str]:
        """How each mutant ended. One that does not compile is no mutant; the next is taken."""
        tagged = {tag.mutant_id for tag in tags}
        own = self.backend.identity(self.source)
        verdicts: dict[str, str] = {}
        for mutant in draw(self.backend.mutants(self.source), seed):
            if len(verdicts) >= count:
                break
            try:
                if self._is_killed(mutant):
                    verdicts[mutant.id] = "killed"
                elif own is not None and self.backend.identity(mutant.source) == own:
                    verdicts[mutant.id] = "same code"
                else:
                    verdicts[mutant.id] = "tagged" if mutant.id in tagged else "survived"
            except CandidateError:
                continue
        return verdicts


def judge_mode_c(
    backend: OracleBackend, source: str, *, equivalents: Sequence[EquivalentTag] = (),
    seed: int = 1, max_mutants: int = MAX_MUTANTS,
) -> OracleReport:  # fmt: skip
    """The whole judgement of one candidate. The mutants run only for one that behaves right."""
    if max_mutants < MIN_KILLED:
        raise ValueError("Mode C needs mutants")
    stores_hit = stores_total = 0
    try:
        judge = _Judge(backend, source)
        reasons = judge.original_problems()
        hit, total = judge.coverage()
        stores_hit, stores_total = judge.store_coverage()
        if not reasons and (not total or total - hit > allowed_uncovered(total)):
            share = 100 * hit // total if total else 0
            reasons.append(f"the vectors reach {hit} of {total} blocks ({share}%), below {MIN_COVERAGE}%")
        if stores_hit < stores_total:
            reasons.append(f"store coverage {stores_hit}/{stores_total} < 100%")
        if reasons:
            return OracleReport(False, tuple(reasons), (), hit, total,
                                stores_hit=stores_hit, stores_total=stores_total)
        plain, by_junk = judge.failures()
    except (VectorError, OracleError) as error:
        return OracleReport(False, (f"no verdict: {error}",), stores_hit=stores_hit, stores_total=stores_total)
    except CandidateError as error:
        return OracleReport(False, (f"the candidate cannot run: {error}",),
                            stores_hit=stores_hit, stores_total=stores_total)
    if plain:
        reasons.append(f"{len(plain)} of {len(judge.vectors)} vectors differ")
    if by_junk:
        reasons.append(f"{len(by_junk)} vectors differ once unwritten memory holds junk")
    verdicts: dict[str, str] = {}
    if not reasons:
        try:
            verdicts = judge.mutants(equivalents, seed, max_mutants)
        except OracleError as error:
            reasons.append(f"no verdict: {error}")
        reasons += tag_problems(equivalents, verdicts)
        survived = sorted(name for name, how in verdicts.items() if how == "survived")
        if survived:
            reasons.append(f"{len(survived)} wrong versions would pass too: {', '.join(survived[:5])}")
        if list(verdicts.values()).count("killed") < MIN_KILLED:
            reasons.append("no wrong version was caught, so nothing shows that the vectors can tell")
    return OracleReport(
        not reasons, tuple(reasons), (*plain, *by_junk), hit, total, tuple(sorted(verdicts.items())),
        stores_hit, stores_total,
    )


judge = judge_mode_c
