"""Match the functions of two builds of one game: patches, or versions for different systems
(stream 4).

Names travel from the build that has them to the one that does not. The anchors are what no
compiler changes: strings, vtable slots, unusual constants. From these the match spreads along
calls and neighbours, round by round. A pair needs a clear lead over every rival on both sides,
and where two candidates come close neither is taken.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from core.schema import ProvenanceRecord
from symbols.build_votes import (
    CallGraph,
    Votes,
    call_votes,
    caller_votes,
    constant_votes,
    digest_votes,
    neighbour_votes,
    total,
)
from symbols.function_facts import ProgramFacts
from symbols.plant_report import PlantReport
from symbols.build_twins import Twins
from symbols.table_alignment import TableAligner, leaf_score

MIN_WEIGHT = 2.0
LEAD = 3.0  # how many times the weight of the best rival a pair needs
_TABLE_WEIGHT = 2.0
_MAX_ROUNDS = 12
_TABLE_ROUNDS = 5  # the slow part, which changes little from round to round
_UNANIMOUS = 0.9
_MIN_CALLEES = 2  # matched ones on both sides, before they can speak against a pair
_AGREEMENT = 4  # at least one in so many has to be the same


@dataclass(frozen=True, slots=True)
class BuildMatch:
    left: int
    right: int
    weight: float
    sources: tuple[str, ...]
    round: int

    @property
    def confidence(self) -> float:
        return round(min(0.99, 0.9 + 0.02 * self.weight + 0.01 * len(self.sources)), 3)

    def provenance(self, build_id: str, name: str, source: str) -> ProvenanceRecord:
        """The claim that the left function has the name that `source` gives the right one."""
        evidence = (f"matches 0x{self.right:08X}", *self.sources)
        return ProvenanceRecord(
            build_id, f"0x{self.left:08X}", name, "cross_build", source, self.confidence, evidence
        )


@dataclass
class BuildAlignment:
    matches: dict[int, BuildMatch] = field(default_factory=dict)
    refused: Counter[str] = field(default_factory=Counter)

    @property
    def pairs(self) -> dict[int, int]:
        return {a: match.right for a, match in self.matches.items()}


class _Solver:
    def __init__(self, left: ProgramFacts, right: ProgramFacts) -> None:
        self.left, self.right = left, right
        self.graphs = CallGraph(left), CallGraph(right)
        self.fixed = total([constant_votes(left, right), digest_votes(left, right)])
        self.aligner = TableAligner(left, right)
        self.tables = Votes()
        self.twins = Twins(left, right)
        self.result = BuildAlignment()
        self.known: dict[int, int] = {}
        self.taken: set[int] = set()
        self.blocked: set[tuple[int, int]] = set()

    def solve(self) -> BuildAlignment:
        for index in range(_MAX_ROUNDS):
            if index % _TABLE_ROUNDS == 0:
                self.tables = self._table_votes()
            twins = self.twins.votes(self.known, {b: a for a, b in self.known.items()})
            votes = total([self.fixed, self.tables, twins, *self._graph_votes()])
            if not self._accept(votes, index):
                break
            self._drop_contradicted()
        return self.result

    def _graph_votes(self) -> list[Votes]:
        kinds = (call_votes, caller_votes, neighbour_votes)
        return [kind(*self.graphs, self.known) for kind in kinds]

    def _table_votes(self) -> Votes:
        """One vote for a pair that nearly all classes agree on, however many they are."""
        votes, back = Votes(), defaultdict(Counter)
        found = self.aligner.votes(dict(self.known))
        for a, partners in found.items():
            for b, count in partners.items():
                back[b][a] += count
        for a, partners in found.items():
            for b, count in partners.items():
                ours, theirs = count / partners.total(), count / back[b].total()
                if min(ours, theirs) >= _UNANIMOUS:
                    votes.add(a, b, _TABLE_WEIGHT, "vtable")
                else:
                    votes.add(a, b, 0.5 * min(ours, theirs), "vtable")
        return votes

    def _accept(self, votes: Votes, index: int) -> int:
        ours: dict[int, list[tuple[float, int]]] = defaultdict(list)
        theirs: dict[int, list[tuple[float, int]]] = defaultdict(list)
        reverse = {b: a for a, b in self.known.items()}
        for (a, b), weight in votes.weight.items():
            if a in self.known or b in self.taken or (a, b) in self.blocked:
                continue
            if not self.twins.is_excluded(a, b, self.known, reverse):
                ours[a].append((weight, b))
                theirs[b].append((weight, a))
        self.result.refused = Counter()
        accepted = 0
        for a, candidates in ours.items():
            weight, b = max(candidates)
            if weight < MIN_WEIGHT:
                self.result.refused["too little evidence"] += 1
            elif not (_leads(candidates, b, weight) and _leads(theirs[b], a, weight)):
                self.result.refused["a rival is close"] += 1
            elif not self._is_plausible(a, b):
                self.result.refused["the functions differ"] += 1
            elif not self.twins.is_settled(a, b, votes, self.known, reverse):
                self.result.refused["other functions have the same code"] += 1
            else:
                sources = tuple(sorted(votes.sources[a, b]))
                self.result.matches[a] = BuildMatch(a, b, round(weight, 3), sources, index)
                accepted += 1
        for match in self.result.matches.values():
            self.known[match.left] = match.right
            self.taken.add(match.right)
        return accepted

    def _is_plausible(self, a: int, b: int) -> bool:
        left, right = self.left.functions.get(a), self.right.functions.get(b)
        if left is None or right is None or leaf_score(left, right) < 0:
            return False
        ratio = left.size / right.size
        return left.size < 64 or right.size < 64 or 1 / 6 < ratio < 6

    def _drop_contradicted(self) -> None:
        """Take back pairs whose own calls go to functions that are matched otherwise."""
        while wrong := self._contradicted():
            for a, b in wrong:
                del self.known[a], self.result.matches[a]
                self.taken.discard(b)
                self.blocked.add((a, b))

    def _contradicted(self) -> list[tuple[int, int]]:
        reverse = {b: a for a, b in self.known.items()}
        return [
            (a, b)
            for a, b in self.known.items()
            if self._is_contradicted(a, b)
            or self.twins.is_excluded(a, b, self.known, reverse)
        ]

    def _is_contradicted(self, a: int, b: int) -> bool:
        ours, theirs = (graph.calls.get(va, ()) for graph, va in zip(self.graphs, (a, b)))
        expected = {self.known[callee] for callee in ours if callee in self.known}
        found = {callee for callee in theirs if callee in self.taken}
        fewest = min(len(expected), len(found))
        return fewest >= _MIN_CALLEES and len(expected & found) * _AGREEMENT < fewest


def _leads(candidates: list[tuple[float, int]], chosen: int, weight: float) -> bool:
    return all(other * LEAD <= weight for other, name in candidates if name != chosen)


def align_builds(left: ProgramFacts, right: ProgramFacts) -> BuildAlignment:
    """Every pair of functions that the evidence settles."""
    return _Solver(left, right).solve()


def run_cross_build_plants() -> PlantReport:
    """Give the aligner misleading builds, and correct ones that it has to align."""
    from symbols.cross_build_plants import run_plants  # it is built on this module

    return run_plants()
