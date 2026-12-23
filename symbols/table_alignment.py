"""Line up the vtables that one class has in two builds of a game.

The slots follow the class's declaration, so slot 7 is the same function in both, unless a
virtual function was added or removed in between. Many slots are trivial functions such as
`return 0`, which look alike. What tells them apart is the family: `IsTree` returns 1 in the
class `Tree` alone. So a slot is compared over all classes that have it from the same ancestor.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Mapping, Sequence

from symbols.function_facts import FunctionFacts, ProgramFacts

_GAP = -2.0
_MARGIN = 5.0  # by how much the best alignment must beat any that pairs a slot differently
_LIMIT = 12.0  # for one slot
_BAND = 12
_MAX_SLOTS = 1500
_NEVER = float("-inf")
_UNKNOWN = FunctionFacts(0, 0)

Pairs = Mapping[int, int]
Key = tuple[str, int]  # a class, and the offset of the base its table is for
Table = Sequence[int]


def leaf_score(left: FunctionFacts, right: FunctionFacts) -> float:
    """How well two functions agree on doing something trivial; negative for a contradiction."""
    if not left.leaf and not right.leaf:
        return 0.5 if left.size and right.size else 0.0
    if left.leaf == right.leaf:
        return 1.0
    kinds = left.leaf.partition(" ")[0], right.leaf.partition(" ")[0]
    if kinds[0] == kinds[1] and kinds[0] in ("get", "member", "float"):
        return 0.0  # a class can be laid out differently, or a constant changed
    return -4.0


def _repeated(tables: Mapping[Key, Table]) -> set[int]:
    """`__purecall` fills several slots of a table, and stands for no function."""
    counts = (Counter(slots) for slots in tables.values())
    return {va for count in counts for va, times in count.items() if times > 1}


class _Families:
    """For each slot of each table, the tables that have the slot from the same ancestor.

    Two tables that share a function in slot k have a common ancestor with more than k slots.
    Then all slots up to k were declared by the same classes.
    """

    def __init__(self, tables: Mapping[Key, Table], ignored: set[int]) -> None:
        self.members: dict[int, list[Key]] = {i: [key] for i, key in enumerate(tables)}
        self._group = {key: i for i, key in enumerate(tables)}
        self._history: dict[Key, list[tuple[int, int]]] = {
            key: [(len(slots), i)] for i, (key, slots) in enumerate(tables.items())
        }
        shared: dict[int, dict[int, list[Key]]] = defaultdict(lambda: defaultdict(list))
        for key, slots in tables.items():
            for index, va in enumerate(slots):
                if va and va not in ignored:
                    shared[index][va].append(key)
        for index in sorted(shared, reverse=True):
            for keys in shared[index].values():
                self._join(index, keys)

    def _join(self, index: int, keys: Sequence[Key]) -> None:
        groups = {self._group[key] for key in keys}
        if len(groups) < 2:
            return
        merged = len(self.members)
        self.members[merged] = sorted(key for group in groups for key in self.members[group])
        for key in self.members[merged]:
            self._group[key] = merged
            self._history[key].append((index, merged))

    def groups(self, key: Key, count: int) -> tuple[int, ...]:
        """The group of tables to look at for each of the first `count` slots."""
        result = [0] * count
        for index, group in self._history[key]:  # from the last slot to the first
            result[: index + 1] = [group] * min(index + 1, count)
        return tuple(result[:count])


class TableAligner:
    def __init__(self, left: ProgramFacts, right: ProgramFacts) -> None:
        self.left, self.right = left, right
        ours, theirs = _flat(left), _flat(right)
        common = sorted(ours.keys() & theirs.keys())
        self.tables = {key: (ours[key], theirs[key]) for key in common}
        self.ignored = _repeated(ours), _repeated(theirs)
        self.families = _Families({key: ours[key] for key in common}, self.ignored[0])
        self._scores: dict[tuple[int, int], float] = {}
        self._columns: dict[tuple[int, int, int], float] = {}
        self._known: Pairs = {}
        self._reverse: dict[int, int] = {}

    def votes(self, known: Pairs) -> dict[int, Counter[int]]:
        """How many classes put each pair of functions in the same slot."""
        self._known, self._reverse = known, {b: a for a, b in known.items()}
        self._columns.clear()
        votes: dict[int, Counter[int]] = defaultdict(Counter)
        done: dict[tuple[tuple[int, ...], int], list[tuple[int, int]]] = {}
        for key, (left, right) in self.tables.items():
            if not left or not right or max(len(left), len(right)) > _MAX_SLOTS:
                continue
            shape = self.families.groups(key, len(left)), len(right)
            if shape not in done:
                done[shape] = self._align(shape[0], len(right))
            for i, j in done[shape]:
                a, b = left[i], right[j]
                if a and b and a not in self.ignored[0] and b not in self.ignored[1]:
                    votes[a][b] += 1
        return votes

    def _pair_score(self, a: int, b: int) -> float:
        if a in self._known or b in self._reverse:
            return 6.0 if self._known.get(a) == b else -6.0
        found = self._scores.get((a, b))
        if found is None:
            left = self.left.functions.get(a, _UNKNOWN)
            right = self.right.functions.get(b, _UNKNOWN)
            shared = set(left.strings) & set(right.strings)
            floats = set(left.floats) & set(right.floats)
            found = leaf_score(left, right) + 3.0 * len(shared) + min(3, len(floats))
            self._scores[a, b] = found
        return found

    def _column_score(self, group: int, i: int, j: int) -> float:
        """How well slot i fits slot j, over all tables of the group."""
        found = self._columns.get((group, i, j))
        if found is None:
            pairs = set()
            for key in self.families.members[group]:
                left, right = self.tables[key]
                if i < len(left) and j < len(right) and left[i] and right[j]:
                    pairs.add((left[i], right[j]))
            total = sum(self._pair_score(a, b) for a, b in pairs)
            found = self._columns[group, i, j] = max(-_LIMIT, min(_LIMIT, total))
        return found

    def _align(self, groups: Sequence[int], width: int) -> list[tuple[int, int]]:
        """The pairs of slots without which any alignment is clearly worse."""
        height = len(groups)
        low, high = min(0, width - height) - _BAND, max(0, width - height) + _BAND
        spans = [range(max(0, i + low), min(width, i + high) + 1) for i in range(height + 1)]
        scores = [
            {j: self._column_score(groups[i], i, j) for j in spans[i] if j < width}
            for i in range(height)
        ]
        before = [dict[int, float]() for _ in spans]  # the best total up to a point
        after = [dict[int, float]() for _ in spans]  # and from there to the end
        for i, span in enumerate(spans):
            above, diagonal = (before[i - 1], scores[i - 1]) if i else ({}, {})
            row, last = before[i], _NEVER if i else 0.0
            for j in span:
                both = above.get(j - 1, _NEVER) + diagonal.get(j - 1, _NEVER)
                last = row[j] = max(both, above.get(j, _NEVER) + _GAP, last)
                last += _GAP
        for i in range(height, -1, -1):
            below, diagonal = (after[i + 1], scores[i]) if i < height else ({}, {})
            row, last = after[i], _NEVER if i < height else 0.0
            for j in reversed(spans[i]):
                both = below.get(j + 1, _NEVER) + diagonal.get(j, _NEVER)
                last = row[j] = max(both, below.get(j, _NEVER) + _GAP, last)
                last += _GAP
        best = before[height][width]
        found = []
        for i in range(height):
            through = {
                j: before[i][j] + score + after[i + 1].get(j + 1, _NEVER)
                for j, score in scores[i].items()
            }
            skipped = max(
                before[i][j] + _GAP + after[i + 1].get(j, _NEVER) for j in spans[i]
            )
            j = max(through, key=through.__getitem__, default=-1)
            rivals = [skipped, *(total for other, total in through.items() if other != j)]
            if j >= 0 and through[j] >= best - 1e-6 and best - max(rivals) >= _MARGIN:
                found.append((i, j))
        return found


def _flat(program: ProgramFacts) -> dict[Key, Table]:
    return {
        (name, offset): slots
        for name, tables in program.vtables.items()
        for offset, slots in tables.items()
    }
