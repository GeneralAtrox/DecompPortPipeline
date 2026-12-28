"""Which vector intrinsics of a source, or of the headers in it, can end up in one function.

Code gets into a function from what it names: functions and macros, and the methods, constructors
and operators of the types that it uses. What a header has besides is nobody's business.
"""
from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass

from modes.mode_a.lint_text import Word, line_of, words_of
from projects.x360.macros import TextTooLarge, definitions, flag_macros
from projects.x360.pieces import Piece, pieces_of
from projects.x360.text import Whole, readings, with_headers
from projects.x360.used import OBJECT, POINTER, VALUE, Used

_DECORATED = re.compile(r"\?\?(?:_[GE]|([01]))(?:\?\$)?(\w+)@|\?(?:\?\$)?(\w+)@")
_OPERATOR = re.compile(r"\?\?(?:\$\?)?(?:[2-9A-Z]|_[0-6UV])")


@dataclass(frozen=True)
class Use:
    name: str
    line: int  # in the source; for a header where it is included
    header: str  # "" for the source itself
    is_reached: bool


def simple_name(name: str) -> str:
    """`Get` of `?Get@Abode@@QAAHXZ`, `Abode` of its constructor and `~Abode` of its destructor.
    Which operator one is does not count."""
    if found := _DECORATED.match(name):
        return found[3] or ("" if found[1] == "0" else "~") + found[2]
    if _OPERATOR.match(name):
        return "operator"
    return name.removeprefix("?").split("@")[0]


def vector_uses(
    text: str, path: str, shared: Mapping[str, str], name: str, wanted: re.Pattern[str], flags: Sequence[str] = ()
) -> Iterator[Use]:
    """Every use of a name that `wanted` matches: all those of the source, and of the headers those
    that the function called `name` can get. `flags` can define macros too. Raises TextTooLarge."""
    whole = with_headers(text, path, {own: header for own, header in shared.items() if own != path})
    given = {text for macros in flag_macros(flags).values() for macro in macros if macro for text in macro.body}
    is_there = wanted.search(whole.code) or any(map(wanted.fullmatch, given))
    if is_there or "##" in whole.code.replace("# ", "#"):
        yield from uses_in(whole, path, name, wanted, flags)


def uses_in(whole: Whole, path: str, name: str, wanted: re.Pattern[str], flags: Sequence[str] = ()) -> Iterator[Use]:
    """The same for a text that has its headers in it."""
    found: dict[tuple[str, int, str], bool] = {}
    for words in readings(whole, wanted, flags):
        places = [at for at, word in enumerate(words) if wanted.fullmatch(word.text)]
        if not places:
            continue
        reached = _reached(words, name, lambda at, words=words: whole.place(words[at].start)[0] == path)
        for at in places:
            own, line = whole.place(words[at].start)
            key = own, line, words[at].text
            found[key] = found.get(key, False) or any(at in span for span in reached)
    for start, own, code, begin in whole.parts:
        if own == path and not start:
            for macro, line in _defined(code, wanted):
                found.setdefault((path, line, macro), False)
    for (own, line, used), is_reached in sorted(found.items()):
        if own == path or is_reached:
            yield Use(used, line, "" if own == path else own, is_reached)


def _defined(code: str, wanted: re.Pattern[str]) -> Iterator[tuple[str, int]]:
    """The intrinsics in the macros of a source, for one that nothing uses."""
    for at, _, macro in definitions(code):
        yield from ((text, line_of(code, at)) for text in macro.body if wanted.fullmatch(text))


def _reached(words: Sequence[Word], name: str, is_own) -> list[range]:
    pieces = pieces_of(words)
    return [span for piece in _Reach(pieces, name, is_own).reached for span in piece.spans]


class _Reach:
    """What a function can get. `self._types` has how far each type is used."""

    def __init__(self, pieces: Sequence[Piece], name: str, is_own) -> None:
        self._known = {name for piece in pieces if piece.kind == "type" for name in piece.names}
        self._names: set[str] = set()
        self._members: set[str] = set()
        self._signs: set[str] = set()
        self._types: dict[str, int] = {}
        self._declared: set[tuple[str, str, int]] = set()
        self._assigned: dict[str, int] = {}
        self._is_followed = False
        self.reached: list[Piece] = []
        own = [piece for piece in pieces if piece.spans[0] and is_own(piece.spans[0].start) or
               not piece.spans[0] and piece.kind == "type" and self._is_beside(piece, is_own)]  # fmt: skip
        roots = self._judged(pieces, own, simple_name(name))
        waiting = [piece for piece in pieces if piece not in roots]
        for piece in roots:
            self._take(piece)
        while found := [piece for piece in waiting if self._is_wanted(piece)] or self._spread():
            if isinstance(found, list):
                for piece in found:
                    self._take(piece)
                taken = set(map(id, found))
                waiting = [piece for piece in waiting if id(piece) not in taken]

    @staticmethod
    def _is_beside(piece: Piece, is_own) -> bool:
        return piece.spans[-1].start < len(piece.words) and is_own(piece.spans[-1].start)

    @staticmethod
    def _judged(pieces: Sequence[Piece], own: Sequence[Piece], name: str) -> list[Piece]:
        """The function that is judged, and each one that is only for its file: its code can end up
        in another one. All of the source if the function is not found."""
        for among in (own, pieces):
            if found := [piece for piece in among if piece.has_body and name in piece.names]:
                return found + [
                    piece for piece in own
                    if piece.kind == "function" and piece.has_body and piece.is_local and piece not in found
                ]  # fmt: skip
        return list(own)

    def _take(self, piece: Piece) -> None:
        self.reached.append(piece)
        used: Used = piece.used
        self._names |= used.names
        self._members |= used.members
        self._signs |= used.signs
        self._declared |= used.declared
        for name, count in used.assigned:
            self._assigned[name] = max(count, self._assigned.get(name, 0))
        if piece.kind != "type":
            self._is_followed |= used.is_followed
            self._use(used, VALUE)
        else:
            self._spread()

    def _use(self, used: Used, most: int) -> bool:
        has_more = False
        for name in used.types.keys() & self._known:
            level = min(used.types[name], most)
            if level > self._types.get(name, 0):
                self._types[name], has_more = level, True
        return has_more

    def _spread(self) -> bool:
        """A type is used as far as the one that it is a part of, which is at least an object."""
        has_more = False
        for name, kind, count in self._declared:
            if self._assigned.get(name, -1) >= count and kind in self._known and self._types.get(kind, 0) < VALUE:
                self._types[kind], has_more = VALUE, True
        for piece in self.reached:
            if piece.kind == "type":
                level = max(self._level(piece), POINTER)
                self._types |= dict.fromkeys(piece.names, level)  # a class and a variable made with it
                has_more |= self._use(piece.used, max(level, OBJECT))
        return has_more

    def _level(self, piece: Piece) -> int:
        return max((self._types.get(name, 0) for name in piece.names), default=0)

    def _is_wanted(self, piece: Piece) -> bool:
        if piece.kind == "type":
            return self._level(piece) > 0 or bool(piece.names & self._names)
        if piece.operator:
            return self._has_operand(piece) and self._has_sign(piece.operator)
        if piece.owner not in self._known:
            return bool(piece.names & self._names)
        level = self._types.get(piece.owner, 0)
        if not level:
            return False
        if piece.owner in piece.names:
            return level == VALUE
        if "~" + piece.owner in piece.names:
            return level == VALUE or "delete" in self._names or "~" in self._signs
        return bool(piece.names & (self._names | self._members))

    def _has_sign(self, operator: str) -> bool:
        if operator == "type" or "operator" in self._names | self._members:
            return True
        if operator.startswith(("new", "delete")):
            return operator[:3] == "new" and "new" in self._names or "delete" in self._names
        if operator in ("()", "[]"):
            return operator[0] in self._signs
        return all(word.text in self._signs for word in words_of(operator))  # `->*` is two words

    def _has_operand(self, piece: Piece) -> bool:
        """Whether there can be something for an operator to work on."""
        least = POINTER if self._is_followed or "operator" in self._names | self._members else OBJECT
        if piece.owner in self._known:
            return self._types.get(piece.owner, 0) >= least
        head = {piece.words[at].text for at in piece.head}
        if known := head & self._known:
            return any(self._types.get(name, 0) >= least for name in known)
        return True


__all__ = ["TextTooLarge", "Use", "simple_name", "uses_in", "vector_uses"]
