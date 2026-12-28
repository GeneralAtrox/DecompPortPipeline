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

from matching.m68k.header import HEADER
from modes.mode_a.lint_text import Word, closing, words_of
from projects.m68k.words import AGGREGATES, BESIDE, WORDS, end_of, end_of_declaration, end_of_type, is_literal
from projects.m68k.words import openers_of, parts_of, start_of_declaration

_SCALARS = {"char": 1, "short": 2, "size_t": 8}  # any other word of C's own is an int or a long
_NUMBER = re.compile(r"(0[xX][0-9a-fA-F]+|\d+)[uUlL]*")
_WIDEST = 8  # of all scalars, and so of what is not known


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


class _Types:
    """The types that a text names. One name with two meanings, in two functions, has the widest of both."""

    def __init__(self, texts: list[str], known: Mapping[str, Kind]) -> None:
        self.known = dict(known)
        words = [Word(text, 0) for text in texts]
        openers = openers_of(words)
        for at, text in enumerate(texts):
            if text in AGGREGATES and texts[at + 2 : at + 3] == ["{"]:
                self.kind_of(texts[at : closing(words, at + 2) + 1])
            elif text == "typedef":
                first = start_of_declaration(texts, openers, at)
                for name, kind in self.declared(texts[first : end_of_declaration(words, at)]):
                    self._learn(name, kind)

    def _learn(self, name: str, kind: Kind) -> None:
        old = self.known.setdefault(name, kind)
        if old != kind:
            self.known[name] = Kind(each=Kind(max(old.widest, kind.widest)))

    def kind_of(self, texts: list[str]) -> Kind:
        """What the words of a type stand for."""
        words = [text for text in texts if text not in BESIDE]
        if not words or words[0] == "enum":
            return Kind(4) if words else _UNKNOWN
        if words[0] not in AGGREGATES:
            if words[0] not in WORDS:
                return self.known.get(words[0], _UNKNOWN)
            return Kind(_WIDEST if words.count("long") > 1 else next((_SCALARS[one] for one in words if one in _SCALARS), 4))
        if "{" not in words:
            return self.known.get(f"struct {words[-1]}", _UNKNOWN)
        first = words.index("{")
        members = [one for part in parts_of(words[first + 1 : end_of(words, first)], ";") for one in self.declared(part)]
        kind = Kind(members=tuple(members)) if members else _UNKNOWN
        if first == 2:
            self._learn(f"struct {words[1]}", kind)
        return kind

    def declared(self, texts: list[str]) -> list[tuple[str, Kind]]:
        """Each name in a declaration, with its type. A struct in a struct may have none."""
        at = end_of_type(texts)
        if not at:
            return []
        kind = self.kind_of(texts[:at])
        return [self._declarator(part, kind) for part in parts_of(texts[at:])]

    def _declarator(self, texts: list[str], kind: Kind) -> tuple[str, Kind]:
        texts = parts_of(parts_of(texts, "=")[0], ":")
        texts, bits = texts[0], texts[1:]
        if bits:
            size = _NUMBER.fullmatch("".join(bits[0]))
            kind = Kind(min((int(size[1], 0) + 7) // 8, kind.widest)) if size else kind
        while texts and (texts[0] == "*" or texts[0] in BESIDE):
            kind = Kind(_WIDEST) if texts[0] == "*" else kind
            texts = texts[1:]
        inner = texts[1 : end_of(texts, 0)] if texts[:1] == ["("] else None
        name, at = texts[0] if texts else "", 1 if inner is None else len(inner) + 2
        if name == "[":
            name, at = "", 0  # a type without a name, as in a literal
        counts = []
        while at < len(texts) and texts[at] == "[":
            size = _NUMBER.fullmatch("".join(texts[at + 1 : end_of(texts, at)]))
            counts.append(int(size[1], 0) if size else None)
            at = end_of(texts, at) + 1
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
    for part in filter(None, parts_of(texts)):
        where = ()
        if part[0] in (".", "[") and "=" in part:
            sides = parts_of(part, "=")
            where, part = tuple(sides[0]), part[len(sides[0]) + 1 :]
        held = _items(part[1 : end_of(part, 0)]) if part[:1] == ["{"] else None
        found.append(_Item(where, held))
    return tuple(found)


def _count(items: tuple[_Item, ...]) -> int:
    return sum(1 if one.held is None else _count(one.held) for one in items)


def _place(kind: Kind, where: tuple[str, ...]) -> int:
    """The place in an array or a struct that a list names. One further inside is not followed."""
    if where[0] == "[" and kind.each and len(where) == end_of(list(where), 0) + 1:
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


def lists(code: str) -> Iterator[tuple[int, int]]:
    """The offset and the bytes of each list of values: of a declaration's, and of a literal such as
    `(u16[]){1, 2}`. A list inside of another one counts with it, but a literal there on its own."""
    words = words_of(code)
    texts, openers = [word.text for word in words], openers_of(words)
    types, done = None, 0
    for at, word in enumerate(words):
        if word.text != "{" or not at:
            continue
        end = closing(words, at)
        if texts[at - 1] == "=":
            if at < done:
                continue  # a part of the list around it
            held = texts[start_of_declaration(texts, openers, at - 1) : at - 1]
        elif texts[at - 1] == ")" and is_literal(texts, openers.get(at - 1, 0)):
            held = texts[openers[at - 1] + 1 : at - 1]  # in a list as well, which may hold no more than its address
        else:
            continue
        done = max(done, end)
        try:
            types = types or _Types(texts, _kit())
            named = types.declared(held)
            size = _bytes(named[-1][1] if named else _UNKNOWN, _items(texts[at + 1 : end]))
        except RecursionError:
            size = (end - at) * _WIDEST
        yield word.start, size
