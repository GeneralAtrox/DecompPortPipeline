"""Evidence that a function of one build is a certain function of another, as weighted votes.

Each source below is wrong now and then, for its own reasons. The solver in `cross_build` asks
for more than one vote, and compares each candidate with its rivals.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from difflib import SequenceMatcher
from typing import Iterable, Mapping

from symbols.function_facts import ProgramFacts

MAX_USERS = 4  # a constant that more functions share says little
_COMMON_CALLEE = 150  # helpers that the compiler calls everywhere
_WEIGHTS = {"strings": 1.0, "floats": 0.6, "ints": 0.4}
_CAPS = {"strings": 4.0, "floats": 2.0, "ints": 1.0}
_LONG_STRING = 6  # a unique string twice as long settles a pair by itself
_DIGEST_SIZE = 24
LARGE = 64  # smaller functions can be equal by chance

Pairs = Mapping[int, int]


class Votes:
    """Weights by pair, and how much of each came from which source."""

    def __init__(self) -> None:
        self.weight: Counter[tuple[int, int]] = Counter()
        self.sources: dict[tuple[int, int], Counter[str]] = defaultdict(Counter)

    def add(self, a: int, b: int, weight: float, source: str) -> None:
        self.weight[a, b] += weight
        self.sources[a, b][source] += weight

    def update(self, other: Votes) -> None:
        self.weight.update(other.weight)
        for pair, sources in other.sources.items():
            self.sources[pair].update(sources)


def _users(program: ProgramFacts, field: str) -> dict[object, set[int]]:
    users: dict[object, set[int]] = defaultdict(set)
    for function in program.functions.values():
        for value in getattr(function, field):
            key = value.casefold() if isinstance(value, str) else value  # file names vary
            users[key].add(function.va)
    return users


def constant_votes(left: ProgramFacts, right: ProgramFacts) -> Votes:
    """Strings, floats and integers that few functions use. The vote is split among those."""
    votes = Votes()
    for field, weight in _WEIGHTS.items():
        ours, theirs = _users(left, field), _users(right, field)
        found: Counter[tuple[int, int]] = Counter()
        for value in ours.keys() & theirs.keys():
            if len(ours[value]) <= MAX_USERS and len(theirs[value]) <= MAX_USERS:
                share = weight / (len(ours[value]) * len(theirs[value]))
                if isinstance(value, str):
                    share *= min(2.0, len(value) / _LONG_STRING)
                for a in ours[value]:
                    for b in theirs[value]:
                        found[a, b] += share
        for (a, b), total in found.items():
            votes.add(a, b, min(total, _CAPS[field]), field)
    return votes


def digest_votes(left: ProgramFacts, right: ProgramFacts) -> Votes:
    """Equal code apart from addresses, for builds for the same processor."""
    votes = Votes()
    if left.arch != right.arch:
        return votes
    groups: list[dict[str, list[int]]] = []
    for program in (left, right):
        by_digest: dict[str, list[int]] = defaultdict(list)
        for function in program.functions.values():
            if function.digest and function.size >= _DIGEST_SIZE:
                by_digest[function.digest].append(function.va)
        groups.append(by_digest)
    for digest in groups[0].keys() & groups[1].keys():
        ours, theirs = groups[0][digest], groups[1][digest]
        if len(ours) == len(theirs) == 1:
            small = left.functions[ours[0]].size < LARGE
            votes.add(ours[0], theirs[0], 1.5 if small else 3.0, "code")
        elif len(ours) * len(theirs) <= 64:
            for a in ours:
                for b in theirs:
                    votes.add(a, b, 1.0 / max(len(ours), len(theirs)), "code")
    return votes


class CallGraph:
    """Calls between the functions of one program, without helpers and library-wide callees."""

    def __init__(self, program: ProgramFacts) -> None:
        self.arch = program.arch
        callers: dict[int, set[int]] = defaultdict(set)
        for function in program.functions.values():
            for target in function.calls:
                if target in program.functions and target != function.va:
                    callers[target].add(function.va)
        self.callers = {va: users for va, users in callers.items() if len(users) <= _COMMON_CALLEE}
        self.calls = {
            va: tuple(target for target in function.calls if target in self.callers)
            for va, function in program.functions.items()
        }
        self.functions = program.functions
        self.order = sorted(program.functions)
        self.position = {va: index for index, va in enumerate(self.order)}


def call_votes(left: CallGraph, right: CallGraph, known: Pairs) -> Votes:
    """Calls of matched functions, in order: what stands between two matched calls on one side
    belongs to what stands between them on the other."""
    votes = Votes()
    reverse = {b: a for a, b in known.items()}
    seen: set[tuple[int, int, int]] = set()

    def vote(a: int, b: int, weight: float, caller: int) -> None:
        if a not in known and b not in reverse and (a, b, caller) not in seen:
            seen.add((a, b, caller))
            votes.add(a, b, weight, "calls")

    for caller, partner in known.items():
        ours, theirs = left.calls.get(caller, ()), right.calls.get(partner, ())
        if not ours or not theirs:
            continue
        # A name for each call: the pair it belongs to, or one that can't be equal.
        named = [known.get(a, -1) for a in ours], [b if b in reverse else -2 for b in theirs]
        i = j = 0
        blocks = SequenceMatcher(None, *named, autojunk=False).get_matching_blocks()
        for block in blocks:
            gap = ours[i : block.a], theirs[j : block.b]
            if len(gap[0]) == len(gap[1]) and gap[0]:
                anchored = len(blocks) > 1 or len(ours) == len(theirs)
                weight = 1.0 if len(gap[0]) == 1 and anchored else 0.6 if anchored else 0.4
                for a, b in zip(*gap):
                    vote(a, b, weight, caller)
            i, j = block.a + block.size, block.b + block.size
    return votes


def caller_votes(left: CallGraph, right: CallGraph, known: Pairs) -> Votes:
    """If only one caller of a matched function is left on each side, they belong together."""
    votes = Votes()
    reverse = {b: a for a, b in known.items()}
    for a, b in known.items():
        ours = [x for x in left.callers.get(a, ()) if x not in known]
        theirs = [y for y in right.callers.get(b, ()) if y not in reverse]
        if ours and theirs and len(ours) * len(theirs) <= 9:
            weight = 1.0 / (len(ours) * len(theirs))
            if len(ours) != len(theirs):
                weight /= 2
            for x in ours:
                for y in theirs:
                    votes.add(x, y, weight, "callers")
    return votes


def neighbour_votes(left: CallGraph, right: CallGraph, known: Pairs) -> Votes:
    """Functions of one source file stay side by side. Equal code confirms it."""
    votes = Votes()
    for a, b in known.items():
        i, j = left.position[a], right.position[b]
        for step in (-1, 1):
            if not 0 <= i + step < len(left.order):
                continue
            x = left.order[i + step]
            if x in known:
                continue
            if 0 <= j + step < len(right.order):
                y = right.order[j + step]
                digest = left.functions[x].digest if left.arch == right.arch else ""
                equal = digest and digest == right.functions[y].digest
                votes.add(x, y, 2.0 if equal else 0.7, "neighbours")
    return votes


def total(parts: Iterable[Votes]) -> Votes:
    votes = Votes()
    for part in parts:
        votes.update(part)
    return votes
