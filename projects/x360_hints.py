"""The one instruction that a source may emit by its number: `db16cyc`, the pause in a wait loop.

The kit of 20764 has `YieldProcessor()` for it, which is `__emit(0x7FFFFB78)`. Older kits only
declare `__emit`, so there a game had to write the same itself. The spelling is fixed, so that no
other number can take its place, and the original has to have the instruction. That it is in the
same place there follows from the comparison of the code.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from modes.lint_text import blanked, joined

HINT = 0x7FFFFB78  # or r31, r31, r31
STATEMENT = "__emit(0x7FFFFB78);"
_LINE = re.compile(rf"[ \t]*{re.escape(STATEMENT)}[ \t]*")
_GOES_ON = re.compile(r"(?:\\|\?\?/)[ \t\v\f\r]*$")
_BY_NAME = re.compile(r"emit", re.I)


def without_hints(text: str, shared: Mapping[str, str], words: Sequence[int], flags: Sequence[str] = ()) -> str:
    """The text with an empty statement for each `db16cyc`, for the lint, which refuses all that is
    left. The text stays as it is where the original has no such instruction, or where a header, a
    macro or a flag has to do with `__emit`, so that the name could mean something else."""
    if HINT not in words or STATEMENT not in text:
        return text
    lines = text.split("\n")
    for at, line in enumerate(lines):
        is_alone = _LINE.fullmatch(line.rstrip("\r")) and not (at and _GOES_ON.search(lines[at - 1]))
        if is_alone:
            lines[at] = line.replace(STATEMENT, ";".ljust(len(STATEMENT)))
    left = "\n".join(lines)
    others = (left, *shared.values())
    if any(map(_BY_NAME.search, flags)) or any(re.search(r"__emit|\bemit\b|##", blanked(joined(own))) for own in others):
        return text
    return left
