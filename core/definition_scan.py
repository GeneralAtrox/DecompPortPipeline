"""Where a text of C++ defines functions, and variables of which a linker takes any copy, with the
full name of each. The text is one that a preprocessor wrote, without comments, its literals empty.

This reads heads, not bodies: what stands before each `{` or `;` that is in no parentheses. A
declarator may stand in as many parentheses as its author likes. Where a head can be read in two
ways, both names are given. Where its `<` and `>` can't be paired, it is said to be unclear.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import chain
from typing import NamedTuple

from core.c_phases import _BLANK
from core.symbol_scopes import Path, operator_name

OWN, HEADER = "\x01", "\x02"  # stand before the text of the source and before that of a header
_MARKS = re.compile(f"[{OWN}{HEADER}]")
_DIRECTIVE = re.compile(rf"^{_BLANK}*(?:#|%:)[^\n]*", re.MULTILINE)
_BRACKET = re.compile(r"[;{}()\[\]]")
# `X<::N::V>` has no digraph in it, whatever C++98 says: no compiler takes it for `X[:N::V>`.
_DIGRAPH = re.compile(r"<%|%>|<:(?!:(?![:>]))|:>")
_MEANT = {"<%": "{", "%>": "}", "<:": "[", ":>": "]"}
_OPERATOR = re.compile(
    r"\boperator\b\s*(\(\s*\)|\[\s*\]|(?:new|delete)\b(?:\s*\[\s*\])?|->\*?|<<=|>>=|<<|>>|&&|\|\|"
    r"|\+\+|--|[-+*/%^&|=!<>]=|[-+*/%^&|~!=<>,]|[^()]*)"
)
_TOKEN = re.compile(r"\w+(?:@\w*)?|::|->|>>|[<>=!]=|\S")
_LABEL = re.compile(r"\s*(?!case\b|default\b)\w+\s*:(?!:)")  # `public:` too
_VARIABLE = re.compile(r"\btemplate\b|\b_*(?:selectany|weak|inline|constexpr)_*\b")
_ANY_COPY = re.compile(r"_*(?:selectany|weak|inline|constexpr)_*")
_TEMPLATE = re.compile(r"\btemplate\b")
_CONTROL = frozenset("if for while switch catch return else do try case default goto".split())
_WITH_GROUP = frozenset(
    "__declspec _declspec __attribute__ __attribute throw noexcept alignas decltype __pragma".split()
)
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
_CLASS = frozenset("class struct union".split())
Tokens = list[str]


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


# --- tokens -----------------------------------------------------------------------------------


def _close(tokens: Tokens, at: int) -> int | None:
    """Where the bracket at `at` closes. `<` and `>` in parentheses compare."""
    opener = tokens[at]
    closer, depth, index = {"(": ")", "[": "]", "<": ">"}[opener], 0, at
    while index < len(tokens):
        if opener == "<" and tokens[index] == "(":
            index = _close(tokens, index) or len(tokens)
        else:
            depth += (tokens[index] == opener) - (tokens[index] == closer)
            if not depth:
                return index
        index += 1
    return None


def _open(tokens: Tokens, at: int) -> int | None:
    """Where the `<` of the `>` at `at` is."""
    angle, round_ = 0, 0
    for index in range(at, -1, -1):
        round_ += (tokens[index] == ")") - (tokens[index] == "(")
        if not round_:
            angle += (tokens[index] == ">") - (tokens[index] == "<")
            if not angle:
                return index
    return None


def _outside(tokens: Tokens) -> Iterator[int]:
    """The places that are in no brackets, those of `(` and `[` with them."""
    at = 0
    while at < len(tokens):
        is_open = tokens[at] in ("(", "[", "<")
        end = _close(tokens, at) if is_open else None
        if not is_open or tokens[at] != "<" or end is None:
            yield at
        at = at + 1 if end is None else end + 1


def _cut(tokens: Tokens, *signs: str) -> Tokens:
    end = next((at for at in _outside(tokens) if tokens[at] in signs), len(tokens))
    return tokens[:end]


def _is_unclear(tokens: Tokens) -> bool:
    """Whether some `<` never closes, as in `Get<1<2>(int)`, or some `>` closes none."""
    tokens = _cut(tokens, ":", "=")
    for at in _outside(tokens):
        if tokens[at] in ("<", ">"):
            return True
        if tokens[at] == "(" and _is_unclear(tokens[at + 1 : _close(tokens, at)]):
            return True
    return False


def _read(head: str, has_shifts: bool = False) -> tuple[Tokens, bool]:
    """The tokens of a head, and whether it is a template's. `>>` closes two templates, or it is a
    shift, as every `>>` was before C++11."""
    while label := _LABEL.match(head):
        head = head[label.end() :]
    text = _OPERATOR.sub(lambda m: f" {_operator(m[1])} ", _MARKS.sub(" ", head))
    tokens, is_template = _TOKEN.findall(text), False
    if not has_shifts:
        tokens = [sign for one in tokens for sign in ([">", ">"] if one == ">>" else [one])]
    while tokens and tokens[0] in ("template", "export"):
        end = _close(tokens, 1) if tokens[1:2] == ["<"] else 0
        if end is None:
            break
        is_template |= end > 2  # `template<>` is one function
        tokens = tokens[end + 1 :]
    kept, at = [], 0
    while at < len(tokens):
        if tokens[at] in _WITH_GROUP and tokens[at + 1 : at + 2] == ["("]:
            at = (_close(tokens, at + 1) or len(tokens)) + 1
        else:
            kept.append(tokens[at])
            at += 1
    return kept, is_template


def _operator(text: str) -> str:
    """The sign of an operator, or nothing for the type that a conversion gives."""
    sign = "".join(text.split())
    is_type = re.match(r"\w", sign) and not re.fullmatch(r"(?:new|delete)(?:\[\])?", sign)
    return operator_name("" if is_type else sign)


# --- declarators ------------------------------------------------------------------------------


def _is_name(token: str) -> bool:
    return token not in _KEYWORDS and re.match(r"[^\W\d]", token) is not None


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
    while at and tokens[at - 1] == "::":
        at -= 1
        before = at - 1
        if before >= 0 and tokens[before] == ">":
            before = (_open(tokens, before) or 0) - 1
            if before < 0 or not _is_name(tokens[before]):  # `X<1<2>::m`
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


def _variables(tokens: Tokens) -> Iterator[Path]:
    """The names of the variables that a statement declares."""
    commas = [at for at in _outside(tokens) if tokens[at] == ","]
    for start, end in zip([-1, *commas], [*commas, len(tokens)]):
        yield from _variable(_cut(tokens[start + 1 : end], "="))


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


def _scope_of(tokens: Tokens, is_template: bool) -> _Scope | None:
    """What a `{` behind these tokens opens, if that is a namespace, a class or `extern "C"`."""
    head = _cut(tokens, ":")
    if "namespace" in head:
        found = _last_name(head)
        return _Scope(found[0] if found else ("",))
    if head[:1] == ["extern"] and set(head[1:]) == {'"'}:
        return _Scope(is_c=True)
    if _CLASS.isdisjoint(head) or any(head[at] in ("(", "=") for at in _outside(head)):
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
    `static` instance that is written out (`is_special`)."""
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
    scopes: list[tuple[int, _Scope]] = []  # with the depth of the parentheses around each
    opened: set[Path] = set()
    start, depth, since_brace = 0, 0, 0

    def around(is_friend: bool = False) -> Path:
        names: Path = ()
        for _, scope in scopes:
            if not (is_friend and scope.is_class):
                names = (None,) if scope.is_block else (*names, *scope.names)
        return names

    def found(paths: Iterator[Path], place: tuple[int, int], tokens: Tokens, is_template: bool,
              is_variable: bool, is_special: bool = False) -> Iterator[Definition]:  # fmt: skip
        names = around("friend" in tokens)
        is_template |= any(scope.is_template for _, scope in scopes)
        for path in dict.fromkeys(paths):
            full = (*names, *path)
            if len(path) > 1 and full[:-1] not in opened:  # a typedef, or what `using` leaves out
                is_class_name = path[-1].lstrip("~") == path[-2]
                full = (None, None if is_class_name else path[-1])
            is_local = not is_variable and _is_local(
                [scope for _, scope in scopes], tokens, path, full, is_template, is_special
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
            start = at + 1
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
            if mark == "{":
                tokens, is_template = _read(head)
                scope = _scope_of(tokens, is_template)
                if not tokens and since_brace < place[0] and not is_inner:  # `int f(a) int a; {`
                    place = since_brace, at + 1
                    for one in code[since_brace:at].split(";"):
                        yield from found(_functions(_read(one)[0]), place, [], False, False)
                elif scope is None and tokens and tokens[0] not in _CONTROL and tokens[-1] != "=":
                    names = chain(_functions(tokens), _functions(_read(head, True)[0]))
                    is_special = not is_template and _TEMPLATE.search(head) is not None
                    yield from found(names, place, tokens, is_template, False, is_special)
                scopes.append((depth, scope or _Scope(is_block=True)))
                if scope:
                    opened.add(around())
                depth, since_brace = 0, start
            elif mark == "}":
                depth = scopes.pop()[0] if scopes else 0
                since_brace = start
