"""C++ text cut into what it declares: functions, types and variables, with what each one names.

It is no parser. Text that it cannot read ends up in the declaration around it, and a word that can
be two things counts as both.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from functools import cached_property

from modes.lint_text import Word, closing

NAME = re.compile(r"[A-Za-z_$][\w$]*")
SCOPE, POINTER, OBJECT, VALUE = 1, 1, 2, 3  # how far a type is used where it is named
_CLASS = frozenset({"class", "struct", "union", "enum", "__interface"})
_ACCESS = frozenset({"public", "private", "protected"})
_BESIDE = frozenset({"__declspec", "_declspec", "__attribute__", "__pragma", "throw", "__align"})
_LOCAL = re.compile(r"static|\w*inline\w*|template", re.I)
_NO_TYPE = frozenset(
    "return else case goto throw new delete sizeof do typedef using operator typename friend if while".split()
)
_BLOCKS = {"(": ")", "[": "]", "{": "}"}


@dataclass(eq=False)
class Piece:
    """One declaration. `owner` is the class or namespace that its name is in."""

    kind: str  # "function", "type" or "variable"
    names: frozenset[str]
    owner: str
    words: Sequence[Word] = field(repr=False)
    spans: list[range] = field(default_factory=list)
    head: range = range(0)
    has_body: bool = False
    is_local: bool = False  # only for the file that it is in
    operator: str = ""  # its sign, or "type" for a conversion

    @cached_property
    def used(self) -> Used:
        hidden = _hidden(self.words, self.head, self.spans[-1].stop) if self.kind == "function" else {}
        found = Used()
        for span in self.spans:
            for at in span:
                text = self.words[at].text
                is_member = at > span.start and self.words[at - 1].text in (".", "->")
                if not is_member and any(at in area for area in hidden.get(text, ())):
                    continue
                if at in self.head and text in self.names and self.kind == "function":
                    continue
                found.add(self.words, at, span, is_member)
        return found


@dataclass(eq=False)
class Used:
    names: set[str] = field(default_factory=set)  # not those behind `.` and `->`
    members: set[str] = field(default_factory=set)
    signs: set[str] = field(default_factory=set)
    types: dict[str, int] = field(default_factory=dict)  # {name: how far it would be used as a type}
    is_followed: bool = False  # something that a pointer leads to is used

    def add(self, words: Sequence[Word], at: int, span: range, is_member: bool) -> None:
        text = words[at].text
        if not NAME.fullmatch(text):
            self.signs.add(text)
            before = words[at - 1].text if at > span.start else ""
            is_operand = NAME.fullmatch(before) and before != "return" or before in (")", "]")
            if text == "*" and not is_operand and (cast := _cast(words, at + 1, span.stop)):
                self.types[cast] = max(OBJECT, self.types.get(cast, 0))
            else:
                self.is_followed |= text == "[" or text == "*" and not is_operand
            return
        (self.members if is_member else self.names).add(text)
        after = at + 1
        if after < span.stop and words[after].text == "<":
            after = angle(words, after, span.stop)
        while after < span.stop and words[after].text in ("const", "volatile", "__restrict"):
            after += 1
        sign = words[after].text if after < span.stop else ""
        level = {"*": POINTER, "::": SCOPE, "&": OBJECT}.get(sign, VALUE)
        self.types[text] = max(level, self.types.get(text, 0))


def _cast(words: Sequence[Word], at: int, end: int) -> str:
    """`Abode` of `(Abode*)`, "" for anything else."""
    close = closing(words, at) if at < end and words[at].text == "(" else end
    if close < end and words[close - 1].text == "*":
        inside = [word.text for word in words[at + 1 : close - 1] if word.text not in ("const", "volatile", "::")]
        if inside and all(NAME.fullmatch(text) for text in inside):
            return inside[-1]
    return ""


def angle(words: Sequence[Word], at: int, end: int) -> int:
    """What follows the `<...>` that begins at `at`; the next word if it does not close."""
    depth, index = 0, at
    while index < end:
        text = words[index].text
        if text in "([":
            index = closing(words, index)
        elif text in ("{", "}", ";"):
            break
        depth += (text == "<") - (text == ">") - 2 * (text == ">>")
        index += 1
        if depth <= 0:
            return index
    return at + 1


def _hidden(words: Sequence[Word], head: range, end: int) -> dict[str, list[range]]:
    """Where a name is that of a parameter or a local variable, from its declaration on."""
    found: dict[str, list[range]] = {}
    blocks, loops = [end], {}
    for at in range(head.start, end):
        text = words[at].text
        while len(blocks) > 1 and at >= blocks[-1]:
            blocks.pop()
        if at >= head.stop and text == "{":
            blocks.append(closing(words, at))
        if text == "for" and words[at + 1].text == "(":
            close = closing(words, at + 1)
            loops[at + 2] = _statement_end(words, close + 1, end)
        if not NAME.fullmatch(text) or not head.start < at < end - 1:
            continue
        if words[at + 1].text not in ("=", ";", ",", ")", "["):
            continue
        start = _type_start(words, at)
        if start is None:
            continue
        before = words[start - 1].text if start else ""
        if at in head:
            if before in ("(", ","):
                found.setdefault(text, []).append(range(at, end))
        elif start in loops:
            found.setdefault(text, []).append(range(at, loops[start]))
        elif before in (";", "{", "}"):
            found.setdefault(text, []).append(range(at, blocks[-1]))
    return found


def _type_start(words: Sequence[Word], at: int) -> int | None:
    """Where the type in `type name` or `type* name` begins."""
    index, count = at - 1, 0
    while index >= 0 and words[index].text in ("*", "&", "const"):
        index -= 1
    while index >= 0 and NAME.fullmatch(words[index].text):
        if words[index].text in _NO_TYPE:
            return None
        index, count = index - 1, count + 1
    return index + 1 if count else None


def _statement_end(words: Sequence[Word], at: int, end: int) -> int:
    while at < end:
        text = words[at].text
        if text == "{":
            return closing(words, at)
        if text == ";":
            return at
        at = closing(words, at) + 1 if text in "([" else at + 1
    return end


def pieces_of(words: Sequence[Word]) -> list[Piece]:
    return _Cutter(words).found


class _Cutter:
    def __init__(self, words: Sequence[Word]) -> None:
        self._words, self.found = words, []
        self._cut(0, len(words), None, False)

    def _cut(self, at: int, end: int, around: Piece | None, is_hidden: bool) -> None:
        """Cut one level. `around` is the class whose members these are."""
        words, start = self._words, at
        while at < end:
            text = words[at].text
            if text in ("(", "["):
                at = closing(words, at) + 1
            elif text == "template" and at + 1 < end and words[at + 1].text == "<":
                at = angle(words, at + 1, end)
            elif text == ":" and at - 1 == start and words[start].text in _ACCESS:
                start = at = at + 1
            elif text == "}":
                start = at = at + 1
            elif text == ";":
                self._declared(start, at, at, around, is_hidden)
                start = at = at + 1
            elif text == "{":
                close = min(closing(words, at), end)
                kind = self._kind(start, at)
                if kind == "values":
                    at = close + 1
                    continue
                if kind == "scope":
                    is_unnamed = words[at - 1].text == "namespace" if at > start else False
                    self._cut(at + 1, close, around, is_hidden or is_unnamed)
                    at = close + 1
                elif kind == "type":
                    at = self._type(start, at, close, end, around, is_hidden)
                else:
                    stop = close + 1
                    while stop < end and words[stop].text == "catch":
                        brace = _statement_end(words, stop + 1, end)
                        stop = min(brace + 1, end)
                    self._declared(start, at, min(stop, end), around, is_hidden)
                    at = stop
                start = at
            else:
                at += 1
        if start < end:
            self._declared(start, end, end, around, is_hidden)

    def _level(self, start: int, end: int) -> Iterator[int]:
        """The places outside all brackets, with every opening one."""
        at = start
        while at < end:
            yield at
            text = self._words[at].text
            if text in _BLOCKS:
                at = closing(self._words, at)
            elif text == "template" and at + 1 < end:
                at = angle(self._words, at + 1, end) - 1
            at += 1

    def _kind(self, start: int, brace: int) -> str:
        texts = [(at, self._words[at].text) for at in self._level(start, brace)]
        plain = [text for _, text in texts]
        if "operator" in plain:
            return "function"
        if "=" in plain:
            return "values"
        opening = next(
            (at for at, text in texts if text == "(" and self._words[at - 1].text not in _BESIDE), brace
        )
        bases = next((at for at, text in texts if text == ":"), brace)
        if _CLASS & set(plain) and (opening == brace or bases < opening):
            return "type"
        return "scope" if opening == brace else "function"

    def _type(self, start: int, brace: int, close: int, end: int, around: Piece | None, is_hidden: bool) -> int:
        """A type with its members, and what is declared with it. Returns what follows."""
        words = self._words
        key = next(at for at in self._level(start, brace) if words[at].text in _CLASS)
        colon = next((at for at in self._level(key, brace) if words[at].text == ":"), brace)
        name, at = "", key + 1
        while at < colon:
            text = words[at].text
            if text in "([":
                at = closing(words, at) + 1
            elif text == "<":
                at = angle(words, at, colon)
            else:
                if NAME.fullmatch(text) and text not in _BESIDE | _CLASS | {"sealed", "abstract"}:
                    name = text
                at += 1
        stop = next((at for at in self._level(close + 1, end) if words[at].text == ";"), end)
        names = {name} | {words[at].text for at in range(close + 1, stop) if NAME.fullmatch(words[at].text)}
        own = Piece("type", frozenset(names - {""}), around.owner if around else "", words)
        own.spans = [range(colon, brace), range(close + 1, stop)]
        if words[key].text == "enum":
            own.spans.append(range(brace, close))
            self.found.append(own)
        elif name or not around:
            self.found.append(own)
            own.owner = name or min(own.names, default="")
            self._cut(brace + 1, close, own, is_hidden)
        else:  # what has no name belongs to the class around it
            around.spans += own.spans
            self._cut(brace + 1, close, around, is_hidden)
        return stop + 1

    def _declared(self, start: int, stop: int, end: int, around: Piece | None, is_hidden: bool) -> None:
        """What has no members: `stop` is where its head ends, `end` its body."""
        words = self._words
        if start >= stop:
            return
        level = [at for at in self._level(start, stop)]
        texts = [words[at].text for at in level]
        is_free = "friend" in texts
        equals = level[texts.index("=")] if "=" in texts and "operator" not in texts else stop
        opening = [
            at for at in level if words[at].text == "(" and at > start and at < equals
            and words[at - 1].text not in _BESIDE and NAME.fullmatch(words[at - 1].text)
            or words[at].text == "(" and at < equals and words[min(closing(words, at) + 1, stop - 1)].text == "("
        ]  # fmt: skip
        has_body = end > stop
        if "typedef" in texts or "using" in texts:
            kind, names = "type", self._variables(start, stop) | self._inner(level)
        elif has_body or opening or "operator" in texts:
            kind, names = "function", self._functions(opening) | self._inner(level)
        elif around and not is_free:
            around.spans.append(range(start, stop))
            if "static" not in texts:
                return
            kind, names = "variable", self._variables(start, stop)
        elif _CLASS & set(texts) and len([text for text in texts if NAME.fullmatch(text)]) == 2:
            return
        else:
            kind, names = "variable", self._variables(start, stop) | self._inner(level)
        own = Piece(kind, frozenset(names), around.owner if around and not is_free else "", words)
        own.spans, own.head, own.has_body = [range(start, end)], range(start, stop), has_body
        first = opening[0] if opening else stop
        own.is_local = is_hidden or bool(around) or any(
            _LOCAL.fullmatch(text) for at, text in zip(level, texts) if at < first
        )  # fmt: skip
        if "operator" in texts:
            self._operator(own, level[texts.index("operator")], stop)
        elif kind != "type" and not own.owner:
            own.owner = self._qualifier(first - 1 if opening else equals - 1, start)
        self.found.append(own)

    def _operator(self, own: Piece, at: int, stop: int) -> None:
        words, index = self._words, at + 1
        if index + 1 < stop and words[index].text in "([":
            index += 2
        while index < stop and words[index].text != "(":
            index += 1
        sign = "".join(word.text for word in words[at + 1 : index])
        is_type = NAME.match(sign) and not sign.startswith(("new", "delete"))
        own.operator = "type" if is_type else sign
        own.names = frozenset({"operator"})
        own.owner = own.owner or self._qualifier(at, own.head.start)

    def _qualifier(self, at: int, start: int) -> str:
        """`Abode` of `Abode::Get`, where `Get` is at `at`."""
        words = self._words
        if at - 1 > start and words[at - 1].text == "~":
            at -= 1
        if at - 2 < start or words[at - 1].text != "::":
            return ""
        at -= 2
        while at > start and words[at].text != "<" and words[at].text in (">", ">>", ","):
            at = next((i for i in range(at, start, -1) if words[i].text == "<"), start) - 1
        return words[at].text if at >= start else ""

    def _functions(self, opening: Iterable[int]) -> set[str]:
        found = set()
        for at in opening:
            text = self._words[at - 1].text if at else ""
            if NAME.fullmatch(text):
                is_end = at > 1 and self._words[at - 2].text == "~"
                found.add("~" + text if is_end else text)
        return found

    def _variables(self, start: int, stop: int) -> set[str]:
        words = self._words
        return {
            words[at].text for at in self._level(start, stop)
            if NAME.fullmatch(words[at].text) and (at + 1 == stop or words[at + 1].text in ("=", ",", "["))
        }  # fmt: skip

    def _inner(self, level: Iterable[int]) -> set[str]:
        """`Name` of `int (*Name)(int)` and of `int (Name)(int)`."""
        words, found = self._words, set()
        for at in level:
            if words[at].text != "(" or (close := closing(words, at)) + 1 >= len(words):
                continue
            if words[close + 1].text in ("(", "["):
                inside = [i for i in range(at + 1, close) if NAME.fullmatch(words[i].text)]
                found |= {words[i].text for i in inside if words[i + 1].text in (")", "(", "[")}
        return found
