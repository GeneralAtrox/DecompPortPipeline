"""How many bytes of data the lists of values in a Mega Drive routine's C hold, whatever they are part of.

Each value counts as wide as what it is stored in, which the declared type says: member by member of a
struct, also where a list leaves out inner braces. What a list leaves out is no data. Where a type
cannot be followed, its widest member counts. The text that is read here has no macros left.
"""
from __future__ import annotations

import functools
import re
from collections import deque
from dataclasses import dataclass
from typing import Iterator, Mapping

from matching.m68k_header import HEADER
from modes.lint_text import Word, closing, words_of
from projects.m68k_words import end_of_declaration, openers_of

_SCALARS = {"char": 1, "short": 2, "size_t": 8}  # any other word of C's own is an int or a long
_WORDS = frozenset("char short int long signed unsigned size_t void float double".split())
_BESIDE = frozenset("static const volatile register extern auto inline restrict typedef".split())
_AGGREGATES = ("struct", "union")
_NAME = re.compile(r"[A-Za-z_]\w*")
_NUMBER = re.compile(r"(0[xX][0-9a-fA-F]+|\d+)[uUlL]*")
_WIDEST = 8  # of all scalars, and so of what is not known
_LITERAL_BEHIND = ("return", "sizeof", "else", "do")


@dataclass(frozen=True)
class Kind:
    """A scalar of `width` bytes, an array of `each`, or a struct of named `members`. `count` is None
    where the text does not give it as a number."""

    width: int = 0
    each: Kind | None = None
    count: int | None = None
    members: tuple[tuple[str, Kind], ...] = ()

    @property
    def is_group(self) -> bool:
        return bool(self.each or self.members)

    @functools.cached_property
    def widest(self) -> int:
        inside = (self.each,) if self.each else (kind for _, kind in self.members)
        return max((kind.widest for kind in inside), default=self.width)


@dataclass(frozen=True)
class _Item:
    """One value of a list, `where` it is said to go, and `held` where it is a list itself."""

    where: tuple[str, ...]
    held: tuple["_Item", ...] | None = None


class _Unclear(ValueError):
    pass


_UNKNOWN = Kind(_WIDEST)


def _parts(texts: list[str], separator: str = ",") -> list[list[str]]:
    """The words between separators that stand in no bracket."""
    found, depth = [[]], 0
    for text in texts:
        depth += (text in ("(", "[", "{")) - (text in (")", "]", "}"))
        if text == separator and not depth:
            found.append([])
        else:
            found[-1].append(text)
    return found


def _end(texts: list[str], at: int) -> int:
    return closing([Word(text, 0) for text in texts], at)


class _Types:
    """The types that a text names. One name with two meanings, in two functions, has the widest of both."""

    def __init__(self, texts: list[str], known: Mapping[str, Kind]) -> None:
        self.known = dict(known)
        words = [Word(text, 0) for text in texts]
        for at, text in enumerate(texts):
            if text in _AGGREGATES and texts[at + 2 : at + 3] == ["{"]:
                self.kind_of(texts[at : closing(words, at + 2) + 1])
            elif text == "typedef":
                for name, kind in self.declared(texts[at + 1 : end_of_declaration(words, at)]):
                    self._learn(name, kind)

    def _learn(self, name: str, kind: Kind) -> None:
        old = self.known.setdefault(name, kind)
        if old != kind:
            self.known[name] = Kind(each=Kind(max(old.widest, kind.widest)))

    def _split(self, texts: list[str]) -> int:
        """Where the type of a declaration ends and its first name or `*` starts."""
        at, has_type = 0, False
        while at < len(texts):
            text = texts[at]
            if text in _AGGREGATES or text == "enum":
                at += 1 + (at + 1 < len(texts) and texts[at + 1] != "{")
                at = _end(texts, at) if texts[at : at + 1] == ["{"] else at - 1
                has_type = True
            elif text not in _BESIDE and text not in _WORDS:
                if has_type or not _NAME.fullmatch(text):
                    break
                has_type = True
            has_type |= text in _WORDS
            at += 1
        return at

    def kind_of(self, texts: list[str]) -> Kind:
        """What the words of a type stand for."""
        words = [text for text in texts if text not in _BESIDE]
        if not words or words[0] == "enum":
            return Kind(4) if words else _UNKNOWN
        if words[0] not in _AGGREGATES:
            if words[0] not in _WORDS:
                return self.known.get(words[0], _UNKNOWN)
            return Kind(_WIDEST if words.count("long") > 1 else next((_SCALARS[one] for one in words if one in _SCALARS), 4))
        if "{" not in words:
            return self.known.get(f"struct {words[-1]}", _UNKNOWN)
        first = words.index("{")
        members = [one for part in _parts(words[first + 1 : _end(words, first)], ";") for one in self.declared(part)]
        kind = Kind(members=tuple(members)) if members else _UNKNOWN
        if first == 2:
            self._learn(f"struct {words[1]}", kind)
        return kind

    def declared(self, texts: list[str]) -> list[tuple[str, Kind]]:
        """Each name in a declaration, with its type. A struct in a struct may have none."""
        at = self._split(texts)
        if not at:
            return []
        kind = self.kind_of(texts[:at])
        return [self._declarator(part, kind) for part in _parts(texts[at:])]

    def _declarator(self, texts: list[str], kind: Kind) -> tuple[str, Kind]:
        texts = _parts(_parts(texts, "=")[0], ":")
        texts, bits = texts[0], texts[1:]
        if bits:
            size = _NUMBER.fullmatch("".join(bits[0]))
            kind = Kind(min((int(size[1], 0) + 7) // 8, kind.widest)) if size else kind
        while texts and (texts[0] == "*" or texts[0] in _BESIDE):
            kind = Kind(_WIDEST) if texts[0] == "*" else kind
            texts = texts[1:]
        inner = texts[1 : _end(texts, 0)] if texts[:1] == ["("] else None
        name, at = texts[0] if texts else "", 1 if inner is None else len(inner) + 2
        if name == "[":
            name, at = "", 0  # a type without a name, as in a literal
        counts = []
        while at < len(texts) and texts[at] == "[":
            size = _NUMBER.fullmatch("".join(texts[at + 1 : _end(texts, at)]))
            counts.append(int(size[1], 0) if size else None)
            at = _end(texts, at) + 1
        for count in reversed(counts):
            kind = Kind(each=kind, count=count)
        return (name, kind) if inner is None else self._declarator(inner, kind)


@functools.lru_cache(maxsize=1)
def _kit() -> Mapping[str, Kind]:
    lines = [line for line in HEADER.splitlines() if not line.startswith("#")]
    return _Types([word.text for word in words_of("\n".join(lines))], {}).known


def _items(texts: list[str]) -> tuple[_Item, ...]:
    """What stands between the braces of a list."""
    found = []
    for part in filter(None, _parts(texts)):
        where = ()
        if part[0] in (".", "[") and "=" in part:
            sides = _parts(part, "=")
            where, part = tuple(sides[0]), part[len(sides[0]) + 1 :]
        held = _items(part[1 : _end(part, 0)]) if part[:1] == ["{"] else None
        found.append(_Item(where, held))
    return tuple(found)


def _count(items: tuple[_Item, ...]) -> int:
    return sum(1 if one.held is None else _count(one.held) for one in items)


def _place(kind: Kind, where: tuple[str, ...]) -> int:
    """The place in an array or a struct that a list names. One further inside is not followed."""
    if where[0] == "[" and kind.each and len(where) == _end(list(where), 0) + 1:
        return 0  # all of an array are of one type
    names = [name for name, _ in kind.members]
    if where[0] == "." and len(where) == 2 and where[1] in names:
        return names.index(where[1])
    raise _Unclear


def _fill(kind: Kind, queue: deque[_Item], *, is_whole: bool) -> int:
    """The bytes that the values fill, which are taken from the queue in the order of C. Without braces
    of its own, a part takes as many as it has room for."""
    if not kind.is_group:
        one = queue.popleft()
        return kind.width if one.held is None else _count(one.held) * kind.width
    total = at = 0
    while queue:
        if queue[0].where:
            if not is_whole:
                break  # it goes to a part of what is around this one
            at = _place(kind, queue[0].where)
            queue[0] = _Item((), queue[0].held)
        if kind.each:
            if not is_whole and kind.count is None:
                raise _Unclear
            if not is_whole and at >= (kind.count or 0):
                break
            part = kind.each
        elif at < len(kind.members):
            part = kind.members[at][1]
        elif is_whole:
            raise _Unclear  # more than there is room for
        else:
            break
        before = len(queue)
        if part.is_group and queue[0].held is not None:
            total += _fill(part, deque(queue.popleft().held), is_whole=True)
        else:
            total += _fill(part, queue, is_whole=False)
        if len(queue) == before:
            raise _Unclear
        at += 1
    return total


def _bytes(kind: Kind, items: tuple[_Item, ...]) -> int:
    try:
        return _fill(kind, deque(items), is_whole=True) if kind.is_group else _count(items) * kind.width
    except _Unclear:
        return _count(items) * kind.widest


def _start(texts: list[str], openers: Mapping[int, int], at: int) -> int:
    """Where the declaration starts whose `=` is at `at`."""
    colons: list[int] = []  # of labels, unless a `?` comes before them
    while at > 0 and texts[at - 1] not in (";", "{", "("):
        at -= 1
        if texts[at] == ":":
            colons.append(at)
        elif texts[at] == "?" and colons:
            colons.pop()
        elif texts[at] in (")", "]"):
            at = openers.get(at, 0)
        elif texts[at] == "}":
            first = openers.get(at, 0)
            before = texts[max(first - 2, 0) : first]
            is_type = any(one in _AGGREGATES or one == "enum" for one in before)
            if not is_type and before[-1:] != ["="] and not (
                before[-1:] == [")"] and _is_literal(texts, openers.get(first - 1, 0))
            ):
                at += 1  # the end of a block or of a function
                break
            at = first
    return colons[0] + 1 if colons else at


def _is_literal(texts: list[str], first: int) -> bool:
    """Whether the parenthesis at `first`, with a brace behind it, is no function's and no condition's."""
    return first > 0 and (texts[first - 1] in _LITERAL_BEHIND or not _NAME.fullmatch(texts[first - 1]))


def lists(code: str) -> Iterator[tuple[int, int]]:
    """The offset and the bytes of each list of values: of a declaration's, and of a literal such as
    `(u16[]){1, 2}`. A list inside of another one counts with it."""
    words = words_of(code)
    texts, openers = [word.text for word in words], openers_of(words)
    types, done = None, 0
    for at, word in enumerate(words):
        if word.text != "{" or not at:
            continue
        end = closing(words, at)
        if texts[at - 1] == "=":
            if at < done:
                continue
            held, done = texts[_start(texts, openers, at - 1) : at - 1], end
        elif texts[at - 1] == ")" and _is_literal(texts, openers.get(at - 1, 0)):
            held = texts[openers[at - 1] + 1 : at - 1]
        else:
            continue
        try:
            types = types or _Types(texts, _kit())
            named = types.declared(held)
            size = _bytes(named[-1][1] if named else _UNKNOWN, _items(texts[at + 1 : end]))
        except RecursionError:
            size = (end - at) * _WIDEST
        yield word.start, size
