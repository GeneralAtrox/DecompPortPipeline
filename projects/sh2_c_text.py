"""C files of an SH-2 workspace as tokens, the way the compiler's preprocessor sees them.

This is no preprocessor: macros stay as they are, and of `#if` only `0` and `1` are judged. What
could make the compiler read something else than these tokens is a problem of its own, so that no
file passes because it was misread.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Iterator, NamedTuple

_TOKEN = re.compile(
    r"""(?P<skip>/\*.*?\*/|[ \t\r\f\v]+)
      | (?P<line_comment>//[^\n]*)
      | (?P<end>\n)
      | (?P<text>L?"(?:[^"\\\n]|\\.)*")
      | (?P<char>L?'(?:[^'\\\n]|\\.)+')
      | (?P<number>\.?[0-9](?:[eE][+-]|[A-Za-z0-9_.])*)
      | (?P<name>[A-Za-z_$][A-Za-z0-9_$]*)
      | (?P<mark>\#\#|\.\.\.|[^\s])""",
    re.VERBOSE | re.DOTALL,
)
_SPLICE = re.compile(r"\\[ \t]*\r?\n")
_TRIGRAPH = re.compile(r"\?\?[=/'()!<>-]")


class Token(NamedTuple):
    kind: str  # "name", "number", "text", "char" or "mark"
    text: str
    line: int
    is_joined: bool = False  # nothing stands between it and the token before


class Directive(NamedTuple):
    name: str
    line: int
    tokens: tuple[Token, ...]  # what follows the name


class Problem(NamedTuple):
    line: int
    text: str


@dataclass
class CText:
    path: str
    tokens: list[Token] = field(default_factory=list)  # without directives and dead code
    directives: list[Directive] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)


def read_c(path: str, content: bytes) -> CText:
    found = CText(path)
    raw = content.decode("latin-1").replace("\r\n", "\n").replace("\r", "\n")
    text, starts = _joined(raw)
    for match in _TRIGRAPH.finditer(text):
        found.problems.append(Problem(_line(starts, match.start()), f"the trigraph {match[0]}"))
    conditions: list[_Condition] = []
    for row in _rows(text, starts, found):
        if row[0].text == "#":
            _directive(found, row, conditions)
        elif all(condition.is_live for condition in conditions):
            found.tokens += row
            _check_row(found, row)
    if conditions:
        found.problems.append(Problem(conditions[-1].line, "an #if without its #endif"))
    return found


def _joined(raw: str) -> tuple[str, list[tuple[int, int]]]:
    """The text with continued lines joined, and (offset there, line of the file) of each piece."""
    pieces, starts, at, line, size = [], [], 0, 1, 0
    for match in [*_SPLICE.finditer(raw), None]:
        piece = raw[at : match.start()] if match else raw[at:]
        for part in piece.splitlines(keepends=True):
            starts.append((size, line))
            size += len(part)
            line += part.endswith("\n")
        pieces.append(piece)
        if match:
            line, at = line + 1, match.end()
    return "".join(pieces), starts or [(0, 1)]


def _line(starts: list[tuple[int, int]], at: int) -> int:
    return starts[max(bisect_right(starts, (at, 1 << 60)) - 1, 0)][1]


def _rows(text: str, starts: list[tuple[int, int]], found: CText) -> Iterator[list[Token]]:
    """The tokens of each line that has any."""
    row: list[Token] = []
    end = -1
    for match in _TOKEN.finditer(text):
        kind, word, line = match.lastgroup or "mark", match[0], _line(starts, match.start())
        if kind == "end":
            if row:
                yield row
            row = []
        elif kind == "line_comment":
            # C89 has no such comment: `a //* b */ c` divides, and what follows is code there.
            if "/*" in word or _line(starts, match.end() - 1) != line:
                found.problems.append(Problem(line, "a `//` comment that C89 reads as code"))
        elif kind != "skip":
            row.append(Token(kind, word, line, match.start() == end))
            end = match.end()
    if row:
        yield row


def _check_row(found: CText, row: list[Token]) -> None:
    for token, after in zip(row, [*row[1:], None]):
        if not token.text.isascii():
            found.problems.append(Problem(token.line, "a character that is not ASCII, outside a comment"))
        elif token.text in ('"', "'", "\\", "`", "@"):
            found.problems.append(Problem(token.line, f"a stray {token.text}"))
        elif after and token.text + after.text in ("%:", "<%", "<:"):
            found.problems.append(Problem(token.line, f"the digraph {token.text}{after.text}"))


@dataclass
class _Condition:
    """An `#if` that is open. `is_live` is False only for text that is certainly left out."""

    line: int
    is_live: bool
    was_certain: bool  # a branch before was `#if 1`, so no later one is used


def _directive(found: CText, row: list[Token], conditions: list[_Condition]) -> None:
    line = row[0].line
    if len(row) == 1:
        return
    name, rest = row[1].text, tuple(row[2:])
    if name in ("if", "ifdef", "ifndef"):
        value = rest[0].text if name == "if" and len(rest) == 1 else ""
        conditions.append(_Condition(line, value != "0", value == "1"))
        return
    if name in ("elif", "else", "endif"):
        if not conditions:
            found.problems.append(Problem(line, f"#{name} without its #if"))
        elif name == "endif":
            conditions.pop()
        else:
            value = rest[0].text if name == "elif" and len(rest) == 1 else ""
            condition = conditions[-1]
            condition.is_live = not condition.was_certain and value != "0"
            condition.was_certain |= value == "1"
        return
    if all(condition.is_live for condition in conditions):
        found.directives.append(Directive(name, line, rest))
        if name not in ("error", "pragma"):
            _check_row(found, list(rest))
