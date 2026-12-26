"""The edits that a pass of `dtk coff split` made to one file, and whether they are among those of another pass.

An edit is a hunk: the lines that went and the lines that came at one place, never one without the other. So a pass that
puts A2 beside A, or that drops A, did not do what a pass did that turned A into A2.
"""
from __future__ import annotations

from bisect import bisect_left
from collections import Counter
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from itertools import pairwise


@dataclass(frozen=True)
class Hunk:
    """Lines with their endings. `above` and `below` are what stayed around them, blank lines included, as far as the
    nearest line with text; None stands there for the start or the end of the file."""

    removed: tuple[bytes, ...]
    added: tuple[bytes, ...]
    above: tuple[bytes | None, ...]
    below: tuple[bytes | None, ...]
    owner: bytes | None  # the nearest line above that is not indented, as the unit of a section in splits.txt

    def is_at(self, other: Hunk) -> bool:
        """The same place. One neighbour may differ, but the start or the end of a file is no neighbour: every file has them."""
        above, below = self.above == other.above, self.below == other.below
        if None in (*self.above, *self.below, *other.above, *other.below):
            return above and below
        return above or below

    def touches(self, other: Hunk) -> bool:
        """Whether added lines stand right beside a line that they stand beside in `other` too, and in the same unit."""
        above, below = self.above == other.above, self.below == other.below
        if _is_indented(self.added[0]) and not above and self.owner != other.owner:
            return False
        return above and below or above and None not in self.above or below and None not in self.below

    def is_some_of(self, other: Hunk) -> bool:
        """Some of the lines that `other` only added, or only removed. Lines that belong together, as those of a unit
        in splits.txt do, go together; so does the whole of a file."""
        if self.removed and self.added or bool(self.removed) != bool(other.removed) or bool(self.added) != bool(other.added):
            return False
        lines = other.removed + other.added
        if any(_is_blank(line) or _is_indented(line) for line in lines) or other.above == other.below == (None,):
            return False
        left = iter(lines)
        return all(line in left for line in self.removed + self.added)


@dataclass(frozen=True)
class FileEdits:
    kind: str  # made, removed, edited, or reordered: then some lines stayed, but in another order
    old: tuple[bytes, ...] = ()
    new: tuple[bytes, ...] = ()
    stays: tuple[tuple[int, int], ...] = ()  # (its index in old, in new) of each line that stayed

    def hunks(self, own: Collection[int] = ()) -> list[tuple[Hunk, tuple[Hunk, ...]]]:
        """[(a hunk, its parts)]. Lines of `old` that are `own` count as not there if they stay: they are no neighbours,
        and what stands on both sides of them is one hunk. Its parts are what it is with them."""
        found, spans = [], []
        edges = [(-1, -1), *self.stays, (len(self.old), len(self.new))]
        for at, ((i, j), (next_i, next_j)) in enumerate(pairwise(edges)):
            if next_i - i > 1 or next_j - j > 1:
                spans.append((at, slice(i + 1, next_i), slice(j + 1, next_j)))
            if next_i not in own and spans:
                parts = tuple(self._hunk([span], ()) for span in spans)
                found.append((self._hunk(spans, own), parts))
                spans = []
        return found

    def _hunk(self, spans: Sequence[tuple[int, slice, slice]], own: Collection[int]) -> Hunk:
        """One hunk of spans, each with the number of lines that stay above it and what it has of `old` and `new`."""
        first, last = spans[0][0], spans[-1][0]
        return Hunk(
            tuple(line for span in spans for line in self.old[span[1]]),
            tuple(line for span in spans for line in self.new[span[2]]),
            self._until_text(range(first - 1, -1, -1), own)[::-1],
            self._until_text(range(last, len(self.stays)), own),
            next((line for at in range(first - 1, -1, -1)
                  if not _is_blank(line := self.old[self.stays[at][0]]) and not _is_indented(line)), None),
        )

    def _until_text(self, order: range, own: Collection[int]) -> tuple[bytes | None, ...]:
        lines: list[bytes | None] = []
        for at in order:
            if (i := self.stays[at][0]) not in own:
                lines.append(self.old[i])
                if not _is_blank(self.old[i]):
                    return tuple(lines)
        return (*lines, None)

    def is_part_of(self, other: FileEdits) -> bool:
        """Whether `other` did all of this to its file, in the same order. A file with moved lines is part of nothing."""
        if self.kind != other.kind or self.kind == "reordered":
            return False
        if self.kind != "edited":
            return (self.old, self.new) == (other.old, other.new)
        own = set(range(len(self.old))) - {i for i, _ in _stays(self.old, other.old)}
        left = iter([hunk for hunk, _ in other.hunks()])
        return all(any(_is_like(hunk, parts, one) for one in left) for hunk, parts in self.hunks(own))


def _is_blank(line: bytes) -> bool:
    return not line.strip()


def _is_indented(line: bytes) -> bool:
    return line[:1] in (b" ", b"\t")


def _is_like(hunk: Hunk, parts: Sequence[Hunk], other: Hunk) -> bool:
    """Whether a hunk is `other`, or some of its lines, at the same place. `parts` are what lines of its own file cut it into."""
    if not hunk.is_at(other) or (hunk.removed, hunk.added) != (other.removed, other.added) and not hunk.is_some_of(other):
        return False
    if not hunk.removed:
        return all(part.touches(other) for part in parts)
    return not hunk.added or len(parts) == 1 or all(len(part.removed) == len(part.added) for part in parts)


def _longest_common(old: Sequence[bytes], new: Sequence[bytes]) -> list[tuple[int, int]]:
    """The indices of a longest common subsequence (Hunt and Szymanski: quick where few lines are the same)."""
    start, end = 0, 0
    while start < min(len(old), len(new)) and old[start] == new[start]:
        start += 1
    while end < min(len(old), len(new)) - start and old[-1 - end] == new[-1 - end]:
        end += 1
    places: dict[bytes, list[int]] = {}
    for j in range(len(new) - end - 1, start - 1, -1):
        places.setdefault(new[j], []).append(j)
    ends: list[int] = []  # ends[n]: the least j at which a common subsequence of n + 1 lines ends
    chains: list[tuple] = []  # and that subsequence: (i, j, the chain before it)
    for i in range(start, len(old) - end):
        for j in places.get(old[i], ()):
            n = bisect_left(ends, j)
            if n < len(ends) and ends[n] == j:
                continue
            ends[n:n + 1], chains[n:n + 1] = [j], [(i, j, chains[n - 1] if n else None)]
    middle, chain = [], chains[-1] if chains else None
    while chain:
        i, j, chain = chain
        middle.append((i, j))
    tail = [(len(old) - n, len(new) - n) for n in range(end, 0, -1)]
    return [*((n, n) for n in range(start)), *reversed(middle), *tail]


def _stays(old: Sequence[bytes], new: Sequence[bytes]) -> list[tuple[int, int]]:
    """(its index in old, in new) of each line that both have: as many lines with text as can be, then the first blank
    lines between those. Which of them stay so does not depend on what stands further away."""
    texts = [[at for at, line in enumerate(lines) if not _is_blank(line)] for lines in (old, new)]
    common = _longest_common([old[i] for i in texts[0]], [new[j] for j in texts[1]])
    found: list[tuple[int, int]] = []
    last_i = last_j = -1
    for i, j in [*((texts[0][a], texts[1][b]) for a, b in common), (len(old), len(new))]:
        free = last_j + 1
        for blank in (at for at in range(last_i + 1, i) if _is_blank(old[at])):
            if (to := next((at for at in range(free, j) if new[at] == old[blank]), None)) is not None:
                found.append((blank, to))
                free = to + 1
        found.append((i, j))
        last_i, last_j = i, j
    return found[:-1]


def edits_of(before: bytes | None, after: bytes | None) -> FileEdits:
    """What turns one content of a file into another; None is a file that is not there.

    Lines with text that both sides have stand in the same order on both, byte for byte: if they do not, the file is
    `reordered`. It is too if a blank line went at one place and came at another, with nothing beside it."""
    old, new = (tuple((side or b"").splitlines(keepends=True)) for side in (before, after))
    stays = tuple(_stays(old, new))
    edits = FileEdits("made" if before is None else "removed" if after is None else "edited", old, new, stays)
    both = Counter(line for line in old if not _is_blank(line)) & Counter(line for line in new if not _is_blank(line))
    blanks = [hunk for hunk, _ in edits.hunks() if all(map(_is_blank, hunk.removed + hunk.added))]
    went = {line for hunk in blanks if not hunk.added for line in hunk.removed}
    came = {line for hunk in blanks if not hunk.removed for line in hunk.added}
    if sum(not _is_blank(old[i]) for i, _ in stays) < both.total() or went & came:
        return FileEdits("reordered", old, new)
    return edits
