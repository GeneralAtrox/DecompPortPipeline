"""The one instruction that a source may emit by its number: `db16cyc`, the pause in a wait loop.

The kit of 20764 has `YieldProcessor()` for it, which is `__emit(0x7FFFFB78)`. Older kits only
declare `__emit`, so there a game had to write the same itself. The spelling is fixed, so that no
other number can take its place, and the original has to have the instruction: `matching.x360.pauses`
looks for it in each function that gets the statement. That it is in the same place there follows
from the comparison of the code.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from modes.mode_a.lint_text import blanked, joined
from projects.x360.macros import TextTooLarge
from projects.x360.text import UnreadableText, with_headers

HINT = 0x7FFFFB78  # or r31, r31, r31
STATEMENT = "__emit(0x7FFFFB78);"
_LINE = re.compile(rf"[ \t]*{re.escape(STATEMENT)}[ \t]*")
_GOES_ON = re.compile(r"(?:\\|\?\?/)[ \t\v\f\r]*$")
_BY_NAME = re.compile(r"__?emit")
_OTHER_USE = re.compile(rf"\b{_BY_NAME.pattern}")


def hint_lines(text: str) -> list[int]:
    """The lines with nothing but the statement in them, from 1. None is part of a longer line."""
    if STATEMENT not in text:
        return []
    lines = text.split("\n")
    return [
        at for at, line in enumerate(lines, 1)
        if _LINE.fullmatch(line.rstrip("\r")) and not (at > 1 and _GOES_ON.search(lines[at - 2]))
    ]  # fmt: skip


def _without(text: str) -> str:
    lines = text.split("\n")
    for at in hint_lines(text):
        lines[at - 1] = lines[at - 1].replace(STATEMENT, ";".ljust(len(STATEMENT)))
    return "\n".join(lines)


def without_hints(
    text: str, path: str, shared: Mapping[str, str], flags: Sequence[str] = ()
) -> tuple[str, Mapping[str, str]]:
    """The source and its headers with an empty statement for each `db16cyc`, for the lint, which
    refuses all that is left. They stay as they are where the source, a header that it includes or a
    flag has another use for `__emit`, so that the name could mean something else. One that a macro
    pastes together is found by the lint, which replaces the macros."""
    if STATEMENT not in text and not any(STATEMENT in header for header in shared.values()):
        return text, shared
    left, headers = _without(text), {own: _without(header) for own, header in shared.items()}
    try:
        files = with_headers(left, path, {own: header for own, header in headers.items() if own != path}).files
    except (UnreadableText, TextTooLarge):
        return text, shared
    others = [left, *(headers[own] for own in files if own != path)]
    if any(map(_BY_NAME.search, flags)) or any(_OTHER_USE.search(blanked(joined(own))) for own in others):
        return text, shared
    return left, headers
