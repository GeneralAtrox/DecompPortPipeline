"""C files of an SH-2 workspace as tokens, the way the compiler's preprocessor sees them.

This is no preprocessor: macros stay as they are, and of `#if` only `0` and `1` are judged. The
text of every other branch is kept, and each token says in which branches it stands. What could make
the compiler read something else than these tokens is a problem of its own, so that no file passes
because it was misread.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Iterator, NamedTuple

from projects.sh2_branches import Arm, Branch, Group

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
    branch: Branch = Branch()


class Directive(NamedTuple):
    name: str
    line: int
    tokens: tuple[Token, ...]  # what follows the name
    branch: Branch = Branch()


class Problem(NamedTuple):
    line: int
    text: str


@dataclass
class CText:
    path: str
    tokens: list[Token] = field(default_factory=list)  # without directives and dead code
    directives: list[Directive] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)
    groups: list[Group] = field(default_factory=list)
    conditions: list[Directive] = field(default_factory=list)  # each `#if` and `#elif`
    split: list[Problem] = field(default_factory=list)  # branches that divide a bracket's text


def read_c(path: str, content: bytes) -> CText:
    found = CText(path)
    raw = content.decode("latin-1").replace("\r\n", "\n").replace("\r", "\n")
    text, starts = _joined(raw)
    for match in _TRIGRAPH.finditer(text):
        found.problems.append(Problem(_line(starts, match.start()), f"the trigraph {match[0]}"))
    conditions: list[_Condition] = []
    depth = 0
    for row in _rows(text, starts, found):
        if row[0].text == "#":
            depth = _directive(found, row, conditions, depth)
        elif all(condition.is_live for condition in conditions):
            branch = _branch(conditions)
            found.tokens += [token._replace(branch=branch) for token in row] if branch else row
            _check_row(found, row)
            for token in row:
                depth += (token.text in ("(", "[", "{")) - (token.text in (")", "]", "}"))
                for condition in conditions:
                    condition.lowest = min(condition.lowest, depth)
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
    depth: int  # of brackets, where the `#if` stands
    lowest: int = 0
    is_live: bool = True
    was_certain: bool = False  # a branch before was `#if 1`, so no later one is used
    asked: Arm = ()  # the conditions so far, without those that are certain
    arm: Arm | None = None  # this branch, or None if it is certainly used
    arms: list[Arm] = field(default_factory=list)

    def open(self, value: str, text: str) -> None:
        """The next branch, whose condition is `value`: "0", "1" or anything else."""
        self.lowest, self.is_live, self.arm = self.depth, not self.was_certain and value != "0", None
        if not self.is_live:
            return
        self.was_certain = value == "1"
        if self.asked or value != "1":
            self.arm = (*self.asked, "else" if value == "1" else text)
            self.arms.append(self.arm)
        if value != "1":
            self.asked = (*self.asked, text)


def _branch(conditions: list[_Condition]) -> Branch:
    return frozenset(condition.arm for condition in conditions if condition.arm)


def _changes(found: CText, condition: tuple[Token, ...]) -> int:
    """How often the macros that a condition names may have changed so far."""
    names = {token.text for token in condition}
    return sum(
        directive.name == "include"
        or directive.name in ("define", "undef") and any(t.text in names for t in directive.tokens[:1])
        for directive in found.directives
    )


def _directive(found: CText, row: list[Token], conditions: list[_Condition], depth: int) -> int:
    """Read a line that begins with `#`, and give the depth of brackets behind it."""
    line = row[0].line
    if len(row) == 1:
        return depth
    name, rest = row[1].text, tuple(row[2:])
    if name in ("if", "ifdef", "ifndef", "elif", "else", "endif"):
        if name in ("elif", "else", "endif"):
            if not conditions:
                found.problems.append(Problem(line, f"#{name} without its #if"))
                return depth
            last = conditions[-1]
            if last.is_live and last.arm and not last.lowest == depth == last.depth:
                found.split.append(Problem(line, "a branch of #if that opens or closes a bracket around it"))
            depth = last.depth
            if name == "endif":
                conditions.pop()
                return depth
        else:
            conditions.append(_Condition(line, depth))
        if name != "else":
            found.conditions.append(Directive(name, line, rest))
        value = rest[0].text if name in ("if", "elif") and len(rest) == 1 else ""
        text = " ".join((name, *(token.text for token in rest), f"@{_changes(found, rest)}"))
        conditions[-1].open("1" if name == "else" else value, text)
        if conditions[-1].is_live and conditions[-1].was_certain and conditions[-1].arms:
            found.groups.append(frozenset(conditions[-1].arms))
        return depth
    if all(condition.is_live for condition in conditions):
        branch = _branch(conditions)
        rest = tuple(token._replace(branch=branch) for token in rest) if branch else rest
        found.directives.append(Directive(name, line, rest, branch))
        if name not in ("error", "pragma"):
            _check_row(found, list(rest))
    return depth
