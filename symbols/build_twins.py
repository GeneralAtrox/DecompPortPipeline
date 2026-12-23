"""Functions that share their code with another one of the same build.

Their code cannot say which is which, and neither can their order, which a linker is free to
change. What they call can, down to a single function, and so can who calls them, the strings they
use and the vtable slots they fill.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Iterator, Mapping

from symbols.build_votes import LARGE, Votes
from symbols.function_facts import ProgramFacts

# These can differ between twins.
_OWN_SOURCES = ("strings", "calls", "callers", "callees", "vtable")
_LEAD = 3.0
_MAX_RIVALS = 64  # with more of them than this, calls alone settle nothing


def _by_digest(program: ProgramFacts) -> dict[str, tuple[int, ...]]:
    """All functions that have the same code, where there are several."""
    groups: dict[str, list[int]] = defaultdict(list)
    for function in program.functions.values():
        if function.digest:
            groups[function.digest].append(function.va)
    return {digest: tuple(group) for digest, group in groups.items() if len(group) > 1}


class Twins:
    def __init__(self, left: ProgramFacts, right: ProgramFacts) -> None:
        self._programs = left, right
        self._by_digest = _by_digest(left), _by_digest(right)
        self._groups = tuple(
            {va: group for group in groups.values() for va in group} for groups in self._by_digest
        )

    def has(self, a: int, b: int) -> bool:
        return a in self._groups[0] or b in self._groups[1]

    def votes(self, known: Mapping[int, int], reverse: Mapping[int, int]) -> Votes:
        """Twins of both builds that call matched functions which belong together, while no other
        pair of these twins could: as good as code that only one function has."""
        votes = Votes()
        if self._programs[0].arch != self._programs[1].arch:
            return votes
        ours, theirs = self._by_digest
        for digest in ours.keys() & theirs.keys():
            left = [a for a in ours[digest] if a not in known]
            right = [b for b in theirs[digest] if b not in reverse]
            if not 0 < len(left) * len(right) <= _MAX_RIVALS:
                continue
            possible = [
                (a, b)
                for a in left
                for b in right
                if not self.is_contradicted(a, b, known, reverse)
            ]
            by_a, by_b = Counter(a for a, _ in possible), Counter(b for _, b in possible)
            for a, b in possible:
                if by_a[a] == by_b[b] == 1 and any(x in known for x in self._callees(0, a)):
                    small = self._programs[0].functions[a].size < LARGE
                    votes.add(a, b, 1.5 if small else 3.0, "callees")
        return votes

    def _callees(self, side: int, va: int) -> set[int]:
        functions = self._programs[side].functions
        calls = functions[va].calls if va in functions else ()
        return {callee for callee in calls if callee in functions and callee != va}

    def is_contradicted(
        self, a: int, b: int, known: Mapping[int, int], reverse: Mapping[int, int]
    ) -> bool:
        """True if one of them calls a matched function whose partner the other does not call."""
        ours, theirs = self._callees(0, a), self._callees(1, b)
        return any(known[x] not in theirs for x in ours if x in known) or any(
            reverse[y] not in ours for y in theirs if y in reverse
        )

    def is_excluded(
        self, a: int, b: int, known: Mapping[int, int], reverse: Mapping[int, int]
    ) -> bool:
        """For functions with twins, a single callee that differs is enough."""
        return self.has(a, b) and self.is_contradicted(a, b, known, reverse)

    def _rivals(
        self, a: int, b: int, known: Mapping[int, int], reverse: Mapping[int, int]
    ) -> Iterator[tuple[int, int]]:
        for other in self._groups[0].get(a, ()):
            if other != a and other not in known:
                yield other, b
        for other in self._groups[1].get(b, ()):
            if other != b and other not in reverse:
                yield a, other

    def is_settled(
        self,
        a: int,
        b: int,
        votes: Votes,
        known: Mapping[int, int],
        reverse: Mapping[int, int],
    ) -> bool:
        """Whether something other than code and position tells the pair from every pair that one
        of the two could form with a twin of the other."""
        if not self.has(a, b):
            return True
        if self.is_contradicted(a, b, known, reverse):
            return False
        own = _own_weight(votes, (a, b))
        for count, rival in enumerate(self._rivals(a, b, known, reverse)):
            if own >= _LEAD * _own_weight(votes, rival) and own:
                continue
            if count >= _MAX_RIVALS or not self.is_contradicted(*rival, known, reverse):
                return False
        return True


def _own_weight(votes: Votes, pair: tuple[int, int]) -> float:
    sources = votes.sources.get(pair)
    return sum(sources[name] for name in _OWN_SOURCES) if sources else 0.0
