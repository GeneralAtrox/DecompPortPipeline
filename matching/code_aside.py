"""Comments and literals are no code. While a draft is edited, one character of no word stands for each
literal and each run of comments, so that no pattern for names can match in them."""
from __future__ import annotations

import re
from collections.abc import Sequence

# A comment to the end of its line has that end with it, so that nothing gets behind it on the line.
_COMMENT = r"(?://(?:\\\n|[^\n])*\n?|/\*.*?(?:\*/|\Z))"
_ASIDE = re.compile(
    rf"(?P<note>{_COMMENT}(?:\s*{_COMMENT})*)|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'"
    r"|[\U000f0000-\U0010ffff]", re.DOTALL,
)  # fmt: skip
_NOTE, _LITERAL, _MANY = 0xF0000, 0x100000, 0xFFFE  # what stands for them: one character each, of no word
_NOTES = re.compile("[\U000f0000-\U000fffff]")
_MASKS = re.compile("[\U000f0000-\U0010ffff]")


def masked(code: str) -> tuple[str, list[str]]:
    """The code with one character in place of each literal and each run of comments, and what these
    were. One with more of them than there are characters stays as it is."""
    aside: list[str] = []

    def hidden(match: re.Match) -> str:
        aside.append(match[0])
        return chr((_NOTE if match["note"] else _LITERAL) + min(len(aside), _MANY) - 1)

    shown = _ASIDE.sub(hidden, code)
    return (shown, aside) if len(aside) <= _MANY else (code, [])


def restored(code: str, aside: Sequence[str]) -> str:
    return _MASKS.sub(lambda match: aside[ord(match[0]) & 0xFFFF], code) if aside else code
