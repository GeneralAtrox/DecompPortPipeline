"""Text of an SH-2 source file where a branch of `#if` begins or ends within a statement.

The tokens of all branches stand one behind the other, so `F #ifdef A *p; #else hidden; #endif` would
read as `F *p; hidden;`, and nobody would see that `F` declares `hidden`. Such a statement is given
once for each way here, whole, and its tokens say in which branch that is.
"""
from __future__ import annotations

from typing import Collection, NamedTuple, Sequence

from projects.sh2_branches import Arm, Group
from projects.sh2_c_text import Token
from projects.sh2_declared import CLOSE, KEYWORDS, OPEN, STATEMENTS, TYPE_WORDS
from projects.sh2_macros import MacroError

_MOST_COPIES, _MOST_TOKENS = 512, 500_000
_ATTRIBUTES = ("__attribute__", "__attribute")
_NO_FUNCTIONS = KEYWORDS | {*_ATTRIBUTES}


class _Place:
    """Where some text leaves off: in which brackets, and whether a statement has just ended. The
    head of a K&R definition, `int f(x) int x; {`, does not end before its body."""

    def __init__(self) -> None:
        self.depth, self.is_end = 0, True
        self._open: list[str] = []  # "block", "type" for that of a struct, "list" of values, or "("
        self._before = ("", "")
        self._called = [""]  # at each depth, what stood in front of the last "(" of the statement
        self._is_head = [False]
        self._type = [""]  # at each depth, the `struct` whose `{` may still follow
        self._has_value = [False]  # at each depth, whether a `=` stands in the statement

    def copy(self) -> _Place:
        other = _Place()
        other.depth, other.is_end, other._before = self.depth, self.is_end, self._before
        other._open = list(self._open)
        other._called, other._is_head = list(self._called), list(self._is_head)
        other._type, other._has_value = list(self._type), list(self._has_value)
        return other

    def step(self, token: Token) -> None:
        text = token.text
        if text in STATEMENTS:
            self._called[-1] = text
        elif text == "(" and self._called[-1] not in STATEMENTS:
            self._called[-1] = self._before[1]
        elif token.kind == "name" and self._before[1] == ")" and self._may_be_head(text):
            called = self._called[-1]
            self._is_head[-1] |= called == ")" or called.isidentifier() and called not in _NO_FUNCTIONS
        kind = self._kind(text)
        self._has_value[-1] |= text == "="
        if text in TYPE_WORDS:
            self._type[-1] = text
        elif token.kind != "name" and not (text == "(" and self._before[1] in _ATTRIBUTES):
            self._type[-1] = ""
        if text in OPEN:
            self._open.append(kind)
            self._called.append("")
            self._is_head.append(False)
            self._type.append("")
            self._has_value.append(False)
            self.depth += 1
            self.is_end = self._open[-1] in ("block", "type")
        elif text in CLOSE:
            closed = self._open.pop() if self._open else "block"
            if len(self._called) > 1:
                self._called.pop()
                self._is_head.pop()
                self._type.pop()
                self._has_value.pop()
            self.depth -= 1
            self.is_end = closed == "block" and self._has_statements()
        else:
            self.is_end = text == ";" and self._has_statements() and not self._is_head[-1]
        if self.is_end:
            self._called[-1], self._is_head[-1] = "", False
            self._type[-1], self._has_value[-1] = "", False
        self._before = (self._before[1], text)

    def is_between_values(self, after: str) -> bool:
        """Whether an entry of an enum or of an initial value ends in front of `after`."""
        return self._open[-1:] == ["list"] and (self._before[1] in (",", "{") or after == "}")

    def _has_statements(self) -> bool:
        return not self._open or self._open[-1] in ("block", "type")

    def _may_be_head(self, text: str) -> bool:
        """Whether a name behind a `)` can be the type of a K&R parameter. Within a function or a
        value it is what a cast converts: `(int)(short)x`."""
        return not self._open and not self._has_value[-1] and text not in _ATTRIBUTES

    def _kind(self, text: str) -> str:
        if text != "{":
            return "("
        is_literal = self._before[1] == ")" and (self._open[-1:] == ["("] or self._called[-1] == "return")
        if is_literal or self._has_value[-1] or self._open[-1:] == ["list"] or self._type[-1] == "enum":
            return "list"
        return "type" if self._type[-1] else "block"


class _Split(NamedTuple):
    start: int
    end: int
    condition: str


def per_branch(
    tokens: Sequence[Token], groups: Collection[Group] = ()
) -> tuple[list[Token], list[Group]]:
    """`tokens` with each statement that a branch divides given once for each way, and the branches
    of which one is always taken, with those that this makes."""
    found: list[Token] = []
    made: set[Group] = set()
    copies = 0
    waiting: list[tuple[list[Token], dict[str, bool], bool]] = [(list(tokens), {}, True)]
    while waiting:
        run, decided, is_last = waiting.pop()
        split = _first_split(run, decided, is_last)
        if split is None:
            found += run
            continue
        copies += 1
        if copies > _MOST_COPIES or len(found) > _MOST_TOKENS:
            raise MacroError("branches of #if divide too many statements")
        start, end, condition = split
        found += run[:start]
        made.add(frozenset({(condition,), (condition, "else")}))
        waiting.append((run[end:], decided, is_last))
        name, is_plain = _named(condition)
        for value in (False, True):  # the last one is read first
            way = [_tagged(t, condition, value) for t in run[start:end] if _is_in(t, condition, value)]
            if way:  # one that is no whole statement must not go on into the next
                way.append(way[-1]._replace(kind="mark", text=";"))
            waiting.append((way, {**decided, name: value == is_plain}, False))
    return found, [*groups, *made]


def _named(condition: str) -> tuple[str, bool]:
    """`#ifndef X` asks what `#ifdef X` does, and wants the opposite."""
    is_plain = not condition.startswith("ifndef ")
    return (condition if is_plain else f"ifdef {condition[7:]}"), is_plain


def _wants(arm: Arm) -> dict[str, bool]:
    """What each condition must be for this branch: the last one true, those before it false."""
    wanted = {}
    for at, condition in enumerate(arm):
        if condition != "else":
            name, is_plain = _named(condition)
            wanted[name] = (at + 1 == len(arm)) == is_plain
    return wanted


def _is_in(token: Token, condition: str, value: bool) -> bool:
    name, is_plain = _named(condition)
    return all(_wants(arm).get(name, value == is_plain) == (value == is_plain) for arm in token.branch)


def _tagged(token: Token, condition: str, value: bool) -> Token:
    if any(condition in arm for arm in token.branch):
        return token
    return token._replace(branch=token.branch | {(condition,) if value else (condition, "else")})


def _undecided(one: Token, other: Token, decided: Collection[str]) -> str | None:
    """A condition that only one of two tokens depends on."""
    if one.branch == other.branch:
        return None
    for arm in sorted(one.branch ^ other.branch):
        for condition in arm:
            if condition != "else" and _named(condition)[0] not in decided:
                return condition
    return None


def _first_split(run: Sequence[Token], decided: Collection[str], is_last: bool) -> _Split | None:
    place = _Place()
    starts = [(0, place.copy())]  # of the statement at each depth that is open
    for at, token in enumerate(run):
        if at and not place.is_end and not place.is_between_values(token.text):
            if condition := _undecided(run[at - 1], token, decided):
                for start, there in reversed(starts):
                    end = _end(run, start, there, at, condition, decided)
                    if end is None and is_last and there.depth == 0:
                        end = len(run)
                    if end:
                        return _Split(start, end, condition)
                raise MacroError(f"a branch of #if at line {token.line} divides more than a statement")
        place.step(token)
        while starts and starts[-1][1].depth > place.depth:
            starts.pop()
        if place.is_end:
            if starts and starts[-1][1].depth == place.depth:
                starts.pop()
            starts.append((at + 1, place.copy()))
    return None


def _end(
    run: Sequence[Token], start: int, there: _Place, split: int, condition: str, decided: Collection[str]
) -> int | None:
    """Where the statement from `start` on has ended whether `condition` is true or not, and
    whatever the others are."""
    ways = [(True, there.copy()), (False, there.copy())]
    known = {*decided, _named(condition)[0]}
    last = [run[start], run[start]]
    for at in range(start, len(run)):
        for value, place in ways:
            if _is_in(run[at], condition, value):
                place.step(run[at])
                last[value] = run[at]
                if place.depth < there.depth:
                    return None
        if at >= split and all(place.is_end and place.depth == there.depth for _, place in ways):
            if not any(_undecided(run[start], token, known) for token in last):
                return at + 1
    return None
