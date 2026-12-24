"""Where a text of C++ defines functions, and variables of which a linker takes any copy, with the
full name of each. The text is one that a preprocessor wrote, without comments, its literals empty.

This reads heads, not bodies: what stands before each `{` or `;` that is in no parentheses. A
declarator may stand in as many parentheses as its author likes. Where a head can be read in two
ways, both names are given. Where its `<` and `>` can't be paired, it is said to be unclear. A head
goes on behind the braces of a class or an enumeration that it names its type by, and behind any that
stand in its parentheses: `extern "C" enum E { Z } h(int x) {` is one head.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import NamedTuple

from core.c_phases import _BLANK
from core.head_tokens import (
    _CLASS, _TAGS, _TYPE_OF, _WITH_GROUP, HEADER, OWN, Tokens, _MARKS, _TOKEN, _behind_templates, _close, _cut,
    _is_instance_head, _is_nameless, _is_unclear, _open, _outside, _read, _scope_sign,
)  # fmt: skip
from core.symbol_scopes import Path

_DIRECTIVE = re.compile(rf"^{_BLANK}*(?:#|%:)[^\n]*", re.MULTILINE)
_BRACKET = re.compile(r"[;{}()\[\]]")
# `X<::N::V>` has no digraph in it, whatever C++98 says: no compiler takes it for `X[:N::V>`.
_DIGRAPH = re.compile(r"<%|%>|<:(?!:(?![:>]))|:>")
_MEANT = {"<%": "{", "%>": "}", "<:": "[", ":>": "]"}
_VARIABLE = re.compile(r"\btemplate\b|\b_*(?:selectany|weak|inline|constexpr)_*\b")
_ANY_COPY = re.compile(r"_*(?:selectany|weak|inline|constexpr)_*")
_TEMPLATE = re.compile(r"\btemplate\b")
_CONTROL = frozenset("if for while switch catch return else do try case default goto".split())
_SPECIFIERS = frozenset(
    "inline __inline _inline __inline__ __forceinline static extern virtual explicit friend typename "
    "const volatile mutable register constexpr auto __cdecl _cdecl __stdcall _stdcall __fastcall "
    "_fastcall __thiscall asm __asm".split()
)
_KEYWORDS = _CONTROL | _SPECIFIERS | _WITH_GROUP | frozenset(
    "void bool char short int long float double signed unsigned wchar_t __int8 __int16 __int32 "
    "__int64 _Bool class struct union enum template using namespace typedef sizeof new delete "
    "__except __finally __try final override".split()
)  # fmt: skip
_DECLARATOR = _SPECIFIERS | {"*", "&"}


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


# --- declarators ------------------------------------------------------------------------------


def _is_name(token: str) -> bool:
    return token not in _KEYWORDS and re.match(r"[^\W\d]", token) is not None


def _to_member(tokens: Tokens, at: int) -> int | None:
    """Where the `*` of a pointer to a member is, `::N::C<T>::*`, if one begins at a place."""
    at += tokens[at : at + 1] == ["::"]
    while at < len(tokens) and _is_name(tokens[at]):
        at += 1
        if tokens[at : at + 1] == ["<"]:
            at = (_close(tokens, at) or len(tokens)) + 1
        if tokens[at : at + 1] != ["::"]:
            return None
        at += 1
        if tokens[at : at + 1] == ["*"]:
            return at
        at += tokens[at : at + 1] == ["template"]
    return None


def _is_ahead_of_name(tokens: Tokens) -> bool:
    """Whether the tokens may stand ahead of a name in the parentheses of its declarator, as `*` and
    `C::*` do. A type may not: what it is ahead of is a parameter."""
    at: int | None = 0
    while at is not None and at < len(tokens):
        at = at if tokens[at] in _DECLARATOR else _to_member(tokens, at)
        at = at if at is None else at + 1
    return at is not None


def _last_name(tokens: Tokens) -> tuple[Path, int] | None:
    """The qualified name at the end of the tokens, and where it begins."""
    at = len(tokens) - 1
    if at >= 0 and tokens[at] == ">":
        at = (_open(tokens, at) or 0) - 1
    if at < 0 or not _is_name(tokens[at]):
        return None
    path: list[str | None] = [tokens[at]]
    if at and tokens[at - 1] == "~":
        path, at = ["~" + tokens[at]], at - 1
    while (sign := _scope_sign(tokens, at)) is not None:
        at, before = sign, sign - 1
        if before >= 0 and tokens[before] == ">":
            before = (_open(tokens, before) or 0) - 1
            if before < 0 or not _is_name(tokens[before]):  # `X<1<2>::m`
                return (None, *path), 0
        if before >= 0 and tokens[before] in _TYPE_OF:  # `decltype(v)::f`
            return (None, *path), 0
        if before < 0 or not _is_name(tokens[before]):  # `int ::f(int)`
            break
        path.insert(0, tokens[before])
        at = before
    return tuple(path), at


def _is_alone(tokens: Tokens, found: tuple[Path, int]) -> bool:
    """Whether nothing before a name could be the type of it. It may then be the type itself, as
    `Foo` in `struct Foo (X<int>::v)`."""
    return all(token in _SPECIFIERS | _CLASS | {"enum"} for token in tokens[: found[1]])


def _is_instance(tokens: Tokens, path: Path) -> bool:
    """Whether some part of the name has the arguments of a template behind it, as `h<int>` has. A
    `static` one is no more local than a declaration ahead of it, `template<> int h<int>(int);`, says."""
    return None in path or any(pair[0] in path and pair[1] == "<" for pair in zip(tokens, tokens[1:]))


def _functions(tokens: Tokens, is_called: bool = False) -> Iterator[Path]:
    """The names of functions that a head without its body may declare. `is_called` says that the
    parameters stand behind the tokens. A name before parentheses may be that of the function or its
    type, as in `V::T (V::m(int a))`, so what is inside is always looked at."""
    tokens = _cut(tokens, ":", "=")
    if is_called and "(" not in tokens and (name := _last_name(tokens)):
        yield name[0]
    for at in _outside(tokens):
        if tokens[at] not in ("(", "<"):
            continue
        found, end = _last_name(tokens[:at]), _close(tokens, at)
        if found and (end or tokens[at] == "<"):  # the `<` never closes: `Get<1<8>>A<2>(int)`
            yield found[0]
        if end is None or tokens[at] == "<":
            continue
        inside, is_followed = tokens[at + 1 : end], tokens[end + 1 : end + 2] == ["("]
        if len(_cut(inside, ",")) == len(inside):  # else they are parameters
            yield from _functions(inside, is_followed or is_called and not found)


def _declarators(tokens: Tokens) -> Iterator[Tokens]:
    """What a statement declares, one by one and without the values. The first has the type too."""
    commas = [at for at in _outside(tokens) if tokens[at] == ","]
    for start, end in zip([-1, *commas], [*commas, len(tokens)]):
        yield _cut(tokens[start + 1 : end], "=")


def _declared(tokens: Tokens, is_inside: bool = False, is_sure: bool = True) -> Iterator[Path]:
    """The name of the function that a declarator with its type declares, and never that of a
    parameter. In `F (h)` a typedef may give the type, or `F` is the function and `h` the type of
    what it takes: both are given then, however many more parentheses `h` stands in. `is_inside` says
    that the tokens stood in parentheses, and `is_sure` that these were not those of parameters."""
    start = next((at for at in _outside(tokens) if tokens[at] == "("), len(tokens))
    found, end = _last_name(tokens[:start]), None
    if not is_sure and not _is_ahead_of_name(tokens[: found[1] if found else start]):
        return
    if found:
        yield found[0]
    if start < len(tokens):
        end = _close(tokens, start)
    is_sure &= not found or end is not None and tokens[end + 1 : end + 2] == ["("]  # `S (h)(int)`
    inside = tokens[start + 1 : end]
    if inside and len(_cut(inside, ",")) == len(inside):  # else they are parameters
        if is_sure or not found or not is_inside and _is_alone(tokens, found):
            yield from _declared(inside, True, is_sure)


def _seen_names(head: str, is_hidden: bool, is_c: bool) -> Iterator[str]:
    """The last names of the functions that a declaration lets other files see: of an instance of a
    template, and of what is `extern "C"` where it `is_hidden`, in a namespace without a name. `is_c`
    says that it stands in an `extern "C" {`. If its `<` and `>` can't be paired, each word is one."""
    readings = [_read(head, has_shifts)[0] for has_shifts in (False, True)]
    is_c = is_hidden and (is_c or '"' in (readings[0][at] for at in _outside(readings[0])))
    if not (is_c or _is_instance_head(head)):
        return
    clear = [tokens for tokens in readings if not _is_unclear(tokens)]
    for tokens in clear:
        for one in _declarators([token for token in tokens if token != '"']):
            if is_c or "(" in one:  # `extern "C" F h;` declares a function by a typedef
                yield from (path[-1] for path in _declared(one))
    if not clear:
        yield from readings[0]


def _variables(tokens: Tokens) -> Iterator[Path]:
    """The names of the variables that a statement declares."""
    for one in _declarators(tokens):
        yield from _variable(one)


def _variable(tokens: Tokens) -> Iterator[Path]:
    while tokens and tokens[-1] == "]" and "[" in tokens:
        tokens = tokens[: len(tokens) - 1 - tokens[::-1].index("[")]
    start = next((at for at in _outside(tokens) if tokens[at] == "("), None)
    found = _last_name(tokens[:start])
    if found:
        yield found[0]
    if start is not None:
        is_type = not found or len(found[0]) > 1 or _is_alone(tokens, found)
        inside = _variable(tokens[start + 1 : _close(tokens, start)])
        yield from (path for path in inside if is_type or len(path) > 1)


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
    return not tags.isdisjoint(head) and not any(head[at] in ("(", "=") for at in _outside(head))


def _behind_type(head: str) -> str | None:
    """With what a head goes on behind the `}` if its `{` opens a type: what it says ahead of that, and
    `int` for the type. None if it opens no type."""
    if not _is_type(_cut(_read(head)[0], ":"), _TAGS):
        return None
    signs = list(_TOKEN.finditer(head.replace(">>", "> >")))
    tokens = [sign[0] for sign in signs]
    first = next((at for at in _outside(tokens) if tokens[at] in _TAGS), None)
    return "" if first is None else f"{head.replace('>>', '> >')[: signs[first].start()]} int "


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
    while head and head[-1] in ("final", "sealed", "abstract"):
        head = head[:-1]
    found = _last_name(head)
    return _Scope(found[0] if found else (None,), True, is_template=is_template)


def _is_body(head: str, depth: int) -> bool:
    """Whether the `{` behind a head begins the body of a function. It may also open the values of a
    variable, a class, or something in parentheses that are still open."""
    if depth:
        return False
    for tokens, is_template in (_read(head, has_shifts) for has_shifts in (False, True)):
        scope = _scope_of(tokens, is_template)
        if scope and scope.is_class or any(tokens[at] == "=" for at in _outside(tokens)):
            return False
    return True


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
                if all(_is_unclear(_read(head, has_shifts)[0]) for has_shifts in (False, True)):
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
                    names = [*_functions(tokens), *_functions(_read(head, True)[0])]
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
