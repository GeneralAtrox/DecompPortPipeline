"""Where a text of C++ defines functions, and variables of which a linker takes any copy, with the
full name of each. The text is one that a preprocessor wrote, without comments, its literals empty.

This reads heads, not bodies: what stands before each `{` or `;` that is in no parentheses. Where a
head can be read in two ways, both names are given (`declarators`). Where it can't be told what its `<` and `>` are, it is unclear. A head
goes on behind the braces of a class or an enumeration that it names its type by, and behind any that
stand in its parentheses: `extern "C" enum E { Z } h(int x) {` is one head.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import NamedTuple

from core.cxx.c_phases import _BLANK
from core.cxx.declarators import _functions, _is_instance, _last_name, _seen_names, _variables
from core.cxx.head_tokens import (
    _CLASS, _CONTROL, _TAGS, HEADER, OWN, Tokens, _MARKS, _as_text, _behind_templates, _class_name, _close,
    _cut, _is_nameless, _is_unclear, _outside, _read, _tokens,
)  # fmt: skip
from core.cxx.symbol_scopes import Path

_DIRECTIVE = re.compile(rf"^{_BLANK}*(?:#|%:)[^\n]*", re.MULTILINE)
_BRACKET = re.compile(r"[;{}()\[\]]")
# `X<::N::V>` has no digraph in it, whatever C++98 says: no compiler takes it for `X[:N::V>`.
_DIGRAPH = re.compile(r"<%|%>|<:(?!:(?![:>]))|:>")
_MEANT = {"<%": "{", "%>": "}", "<:": "[", ":>": "]"}
_VARIABLE = re.compile(r"\btemplate\b|\b_*(?:selectany|weak|inline|constexpr)_*\b")
_ANY_COPY = re.compile(r"_*(?:selectany|weak|inline|constexpr)_*")
_TEMPLATE = re.compile(r"\btemplate\b")


class Definition(NamedTuple):
    """`path` is the full name. None in it is a class without a name; at its start, any scopes.
    It is empty if `is_unclear`: then no name could be told for certain. `is_local` says of a
    function that no other file can see it."""

    path: Path
    is_own: bool  # any part of its head is the source's
    is_template: bool
    is_variable: bool = False
    is_unclear: bool = False
    is_local: bool = False


@dataclass(frozen=True)
class _Scope:
    names: Path = ()
    is_class: bool = False
    is_block: bool = False  # of a function
    is_template: bool = False
    is_c: bool = False  # `extern "C" {`


# --- the text ---------------------------------------------------------------------------------


class _Origins:
    """Whose text a place is: that of the last mark before it, or the source's."""

    def __init__(self, code: str) -> None:
        self.code = code
        self.places = [match.start() for match in _MARKS.finditer(code)]

    def is_own(self, start: int, end: int) -> bool:
        """Whether anything but blanks between two places is the source's."""
        first, last = bisect_right(self.places, start), bisect_right(self.places, end - 1)
        edges = [start, *self.places[first:last], end]
        return any(
            (index == 0 or self.code[self.places[index - 1]] == OWN)
            and not self.code[low:high].strip(OWN + HEADER).isspace()
            and low < high
            for index, (low, high) in enumerate(zip(edges, edges[1:]), first)
        )


def _is_type(head: Tokens, tags: frozenset[str]) -> bool:
    """Whether a `{` behind these tokens, without what follows a `:`, opens a type of these tags."""
    return not tags.isdisjoint(head) and {"=", "("}.isdisjoint(head[at] for at in _outside(head))


def _behind_type(head: str) -> str | None:
    """With what a head goes on behind the `}` if its `{` opens a type: what it says ahead of that, and
    `int` for the type. None if it opens no type."""
    if not _is_type(_cut(_read(head)[0], ":"), _TAGS):
        return None
    tokens = _tokens(head)
    lists = [  # a `class` in one of these is a parameter
        range(at, _close(tokens, at + 1) or at)
        for at, pair in enumerate(zip(tokens, tokens[1:])) if pair == ("template", "<")
    ]  # fmt: skip
    tags = (at for at in _outside(tokens) if tokens[at] in _TAGS)
    first = next((at for at in tags if not any(at in one for one in lists)), None)
    return "" if first is None else f"{_as_text(tokens[:first])} int "


def _scope_of(tokens: Tokens, is_template: bool) -> _Scope | None:
    """What a `{` behind these tokens opens, if that is a namespace, a class or `extern "C"`."""
    head = _cut(tokens, ":")
    if "namespace" in head:
        found = _last_name(head)
        return _Scope(found[0] if found else ("",))
    if head[:1] == ["extern"] and set(head[1:]) == {'"'}:
        return _Scope(is_c=True)
    if not _is_type(head, _CLASS):
        return None
    found = _class_name(head)
    return _Scope(found.path if found else (None,), True, is_template=is_template)


def _is_body(head: str, depth: int) -> bool:
    """Whether the `{` behind a head begins the body of a function. It may also open the values of a
    variable, a class, or something in parentheses that are still open."""
    if depth:
        return False
    tokens, is_template = _read(head)
    scope = _scope_of(tokens, is_template)
    return not (scope and scope.is_class) and all(tokens[at] != "=" for at in _outside(tokens))


def _is_local(scopes: list[_Scope], tokens: Tokens, path: Path, full: Path, is_template: bool,
              is_special: bool) -> bool:  # fmt: skip
    """Whether no other file can see the function with this head, of which `path` is the name as it
    stands there. In doubt one can. What MSVC 6.5 and CodeWarrior GC 2.6 write into an object says
    where: both let others see a friend, and `::h` wherever it stands; MSVC a `static` template,
    `static int N::h()` and what is `extern "C"` in a namespace without a name; CodeWarrior a
    `static` instance that is written out. `is_special` is one that is written out, or whose name was
    declared as such, or as `extern "C"` in such a namespace: an earlier declaration decides."""
    words = set(_cut(tokens, "("))
    is_global = any(pair == ("::", path[0]) for pair in zip(tokens, tokens[1:]))
    if not tokens or is_special or is_global or "friend" in words:
        return False
    if "static" in words and not any(scope.is_class or scope.is_block for scope in scopes):
        return len(path) == 1 and not is_template
    if "" in full:
        return "extern" not in words and not any(scope.is_c for scope in scopes)
    outermost = next((at for at, scope in enumerate(scopes) if scope.is_block), len(scopes))
    return len(path) == 1 and any(scope.is_class for scope in scopes[outermost:])


def definitions(code: str) -> Iterator[Definition]:
    """Every definition in the text. `OWN` and `HEADER` in it say whose the text behind them is."""
    code = _DIGRAPH.sub(lambda match: _MEANT[match[0]], _DIRECTIVE.sub("", code))
    origins = _Origins(code)
    # With the depth of the parentheses around each, and the head that goes on behind it, if one does.
    scopes: list[tuple[int, _Scope, tuple[str, int] | None]] = []
    opened: set[Path] = set()
    seen_outside: set[str] = set()  # the functions that a declaration lets other files see
    start, depth, since_brace = 0, 0, 0
    begun: tuple[str, int] | None = None  # the head so far, and where it begins

    def around(is_friend: bool = False) -> Path:
        names: Path = ()
        for _, scope, _ in scopes:
            if is_friend and scope.is_class:  # `struct N::V {` may stand in another namespace
                names = names if len(scope.names) == 1 else (None,)
            else:
                names = (None,) if scope.is_block else (*names, *scope.names)
        return names

    def found(paths: Iterable[Path], place: tuple[int, int], tokens: Tokens, is_template: bool,
              is_variable: bool, is_special: bool = False) -> Iterator[Definition]:  # fmt: skip
        names = around("friend" in tokens)
        if "friend" not in tokens:  # that is no member, but one function, whatever its class is
            is_template |= any(scope.is_template for _, scope, _ in scopes)
        for path in dict.fromkeys(paths):
            full = (*names, *path)
            if len(path) > 1 and full[:-1] not in opened:  # a typedef, or what `using` leaves out
                is_class_name = path[-1].lstrip("~") == path[-2]
                full = (None, None if is_class_name else path[-1])
            is_seen = is_special or path[-1] in seen_outside or _is_instance(tokens, path)
            is_local = not is_variable and _is_local(
                [scope for _, scope, _ in scopes], tokens, path, full, is_template, is_seen
            )
            yield Definition(
                full, origins.is_own(*place), is_template, is_variable, is_local=is_local
            )

    for match in _BRACKET.finditer(code):
        mark, at = match[0], match.start()
        if mark in "([":
            depth += 1
        elif mark in ")]":
            depth = max(0, depth - 1)
        elif mark == ";" and depth:
            continue
        else:
            head, place = code[start:at], (start, at + 1)
            if begun and _MARKS.sub(" ", head).strip():
                head, place = begun[0] + head, (begun[1], at + 1)
            start, begun = at + 1, None
            is_inner = bool(scopes) and scopes[-1][1].is_block
            is_variable = mark != "}" and _VARIABLE.search(head) is not None
            is_variable = is_variable and not (mark == "{" and _is_body(head, depth))
            if not is_inner and (mark == "{" or is_variable):
                if _is_unclear(head, mark == "{"):
                    yield Definition((), origins.is_own(*place), False, is_unclear=True)
            if is_variable:
                tokens, is_template = _read(head)
                is_any = any(map(_ANY_COPY.fullmatch, re.findall(r"\w+", head)))
                paths = (p for p in _variables(tokens) if is_any or is_template and len(p) > 1)
                yield from found(paths, place, tokens, is_template, True)
            is_hidden = "" in around()
            if mark == ";" and not is_inner and (is_hidden or _TEMPLATE.search(head)):
                is_c = any(scope.is_c for _, scope, _ in scopes)
                seen_outside.update(_seen_names(head, is_hidden, is_c))
            if mark == "{":
                tokens, is_template = _read(head)
                scope, names = _scope_of(tokens, is_template), []
                if not tokens and since_brace < place[0] and not is_inner:  # `int f(a) int a; {`
                    place, parts = (since_brace, at + 1), code[since_brace:at].split(";")
                    names = [path for one in parts for path in _functions(_read(one)[0])]
                    yield from found(names, place, [], False, False)
                elif scope is None and tokens and tokens[0] not in _CONTROL and tokens[-1] != "=":
                    names = [*_functions(tokens)]
                    is_special = not is_template and any(True for _ in _behind_templates(head))
                    yield from found(names, place, tokens, is_template, False, is_special)
                is_named = names or is_inner or depth or tokens[-1:] == ["="]
                if not is_named and _is_nameless(head, scope is not None):
                    yield Definition((), origins.is_own(*place), False, is_unclear=True)
                ahead = None if is_inner else head if depth else _behind_type(head)
                scopes.append((
                    depth, scope or _Scope(is_block=True), None if ahead is None else (ahead, place[0])
                ))  # fmt: skip
                if scope:
                    opened.add(around())
                depth, since_brace = 0, start
            elif mark == "}":
                depth, _, begun = scopes.pop() if scopes else (0, None, None)
                since_brace = start
