"""Line numbers of a whole unit from before one of its functions was filled in.

A body that is longer or shorter than what stood there moves all that follows it, and with that every
`__LINE__`: the names that `static_assert` makes, and the numbers that an `assert` hands over. The
unit from before is therefore read with the numbers that its lines have in the new one. No line of
it changes, so whatever then still differs was written by somebody.
"""
from __future__ import annotations

import re

_BLANK = rb"[\0-\t\v-\x20]*"
_GROUP = re.compile(rb"%b(?:#|%%:)%b(if|el|endif)" % (_BLANK, _BLANK))
_GOES_ON = (b"\\", b"??/", b",", b"(")  # a directive behind such a line would be part of it


def _shared_at_end(old: list[bytes], new: list[bytes]) -> int:
    pairs = enumerate(zip(reversed(old), reversed(new)))
    return next((at for at, (a, b) in pairs if a.rstrip() != b.rstrip()), min(len(old), len(new)))


def aligned(before: bytes, source: bytes) -> bytes:
    """The unit `before`, with a `#line` where the lines begin that end `source` too. It gives no
    file, so that `__FILE__` stays. A compiler skips one in an `#if` that is false, so each group
    that is open there is followed by another."""
    old, new = before.rstrip().split(b"\n"), source.rstrip().split(b"\n")
    moved = len(new) - len(old)
    if not moved:
        return before
    first = len(old) - _shared_at_end(old, new)
    lines, depth, is_due = old[:first], 0, True
    for number, line in enumerate(old[first:], first + 1):
        if is_due and not (lines and lines[-1].rstrip().endswith(_GOES_ON)):
            lines.append(b"#line %d" % (number + moved))
            is_due = False
        lines.append(line)
        if found := _GROUP.match(line):
            if found[1] == b"if":
                depth += 1
            elif not depth:
                is_due = True
            elif found[1] == b"endif":
                depth -= 1
    return b"\n".join(lines) + before[len(before.rstrip()) :]
