"""The line edits that a pass of `dtk coff split` made to one file, and whether they are among those of another pass."""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class LineEdit:
    """A line that was removed or added, its line ending included, between the nearest lines with text that stayed."""

    line: bytes
    above: bytes | None  # None: the start or the end of the file
    below: bytes | None

    def is_like(self, other: LineEdit) -> bool:
        """The same line at the same place. One neighbour may differ: another change can stand right beside it."""
        return self.line == other.line and (self.above == other.above or self.below == other.below)


@dataclass(frozen=True)
class FileEdits:
    kind: str  # made, removed, edited, or reordered: then the lines do not explain what happened to the bytes
    removed: tuple[LineEdit, ...] = ()
    added: tuple[LineEdit, ...] = ()

    def is_part_of(self, other: FileEdits) -> bool:
        """Whether `other` did all of this to its file, in the same order. A file with moved lines is part of nothing."""
        return self.kind == other.kind != "reordered" and _is_within(self.removed, other.removed) and _is_within(self.added, other.added)


def _is_within(few: Sequence[LineEdit], many: Sequence[LineEdit]) -> bool:
    left = iter(many)
    return all(any(one.is_like(other) for other in left) for one in few)


def _placed(lines: Sequence[bytes], edited: Sequence[int]) -> tuple[LineEdit, ...]:
    stays = [bool(line.strip()) for line in lines]
    for at in edited:
        stays[at] = False
    below, last = {}, None
    wanted = set(edited)
    for at in range(len(lines) - 1, -1, -1):
        if at in wanted:
            below[at] = last
        elif stays[at]:
            last = lines[at]
    found, last = [], None
    for at, line in enumerate(lines):
        if at in wanted:
            found.append(LineEdit(line, last, below[at]))
        elif stays[at]:
            last = line
    return tuple(found)


def edits_of(before: bytes | None, after: bytes | None) -> FileEdits:
    """What turns one content of a file into another; None is a file that is not there.

    Only lines that one side has more often than the other are edits. All others have to stand in the same order on
    both sides, byte for byte: if they do not, the file is `reordered`."""
    old, new = (before or b"").splitlines(keepends=True), (after or b"").splitlines(keepends=True)
    gone, come = Counter(old) - Counter(new), Counter(new) - Counter(old)
    removed, added = [], []
    i = j = 0
    while i < len(old) or j < len(new):
        if i < len(old) and j < len(new) and old[i] == new[j]:
            i, j = i + 1, j + 1
        elif i < len(old) and gone[old[i]]:
            gone[old[i]] -= 1
            removed.append(i)
            i += 1
        elif j < len(new) and come[new[j]]:
            come[new[j]] -= 1
            added.append(j)
            j += 1
        else:
            return FileEdits("reordered")
    kind = "made" if before is None else "removed" if after is None else "edited"
    return FileEdits(kind, _placed(old, removed), _placed(new, added))
