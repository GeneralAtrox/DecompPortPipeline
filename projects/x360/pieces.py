"""C++ text cut into what it declares: functions, types and variables, with what each one names.

It is no parser. Text that it cannot read ends up in the declaration around it, and a word that can
be two things counts as both.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from functools import cached_property

from modes.mode_a.lint_text import Word, closing
from projects.x360.used import CLASS, NAME, Used, angle, hidden_names, statement_end

_ACCESS = frozenset({"public", "private", "protected"})
_BESIDE = frozenset({"__declspec", "_declspec", "__attribute__", "__pragma", "throw", "__align"})
_LOCAL = re.compile(r"static|\w*inline\w*|template", re.I)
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
        hidden = hidden_names(self.words, self.head, self.spans[-1].stop) if self.kind == "function" else {}
        found = Used()
        for span in self.spans:
            for at in span:
                text = self.words[at].text
                is_member = at > span.start and self.words[at - 1].text in (".", "->")
                if not is_member and text in hidden and not self._is_qualified(at) and any(
                    at in area for area in hidden[text]
                ):  # fmt: skip
                    continue
                if at in self.head and text in self.names and self.kind == "function":
                    continue
                found.add(self.words, at, span, is_member)
        return found

    def _is_qualified(self, at: int) -> bool:
        """Whether a word is a name that no parameter or local variable can hide: one with `::` on
        either side, or that of a type in `struct Abode`."""
        before = self.words[at - 1].text if at else ""
        return before == "::" or before in CLASS or at + 1 < len(self.words) and self.words[at + 1].text == "::"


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
                        brace = statement_end(words, stop + 1, end)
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
        if CLASS & set(plain) and (opening == brace or bases < opening):
            return "type"
        return "scope" if opening == brace else "function"

    def _type(self, start: int, brace: int, close: int, end: int, around: Piece | None, is_hidden: bool) -> int:
        """A type with its members, and what is declared with it. Returns what follows."""
        words = self._words
        key = next(at for at in self._level(start, brace) if words[at].text in CLASS)
        colon = next((at for at in self._level(key, brace) if words[at].text == ":"), brace)
        name, at = "", key + 1
        while at < colon:
            text = words[at].text
            if text in "([":
                at = closing(words, at) + 1
            elif text == "<":
                at = angle(words, at, colon)
            else:
                if NAME.fullmatch(text) and text not in _BESIDE | CLASS | {"sealed", "abstract"}:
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
        elif CLASS & set(texts) and len([text for text in texts if NAME.fullmatch(text)]) == 2:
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
        first = next((word.text for word in words[at + 1 : index] if word.text != "::"), "")
        is_type = NAME.match(first) and first not in ("new", "delete")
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
