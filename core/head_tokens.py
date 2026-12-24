"""The tokens of the head of a declaration in C++, and which of them stand in brackets, for
`definition_scan`. The text is one that a preprocessor wrote, without comments, its literals empty.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache
from typing import NamedTuple

from core.symbol_scopes import Path, operator_name

OWN, HEADER = "\x01", "\x02"  # stand before the text of the source and before that of a header
_MARKS = re.compile(f"[{OWN}{HEADER}]")
_OPERATOR = re.compile(
    r"\boperator\b\s*(\(\s*\)|\[\s*\]|(?:new|delete)\b(?:\s*\[\s*\])?|->\*?|<<=|>>=|<<|>>|&&|\|\|"
    r"|\+\+|--|[-+*/%^&|=!<>]=|[-+*/%^&|~!=<>,]|[^()]*)"
)
_TOKEN = re.compile(r"\w+(?:@\w*)?|::|->|>>|<<|[<>=!]=|\S")
_LABEL = re.compile(r"\s*(?!case\b|default\b)\w+\s*:(?!:)")  # `public:` too
_TYPE_OF = frozenset("decltype typeof __typeof __typeof__".split())  # these give a type
_WITH_GROUP = frozenset(
    "__declspec _declspec __attribute__ __attribute throw noexcept alignas __pragma".split()
) | _TYPE_OF
_CLASS = frozenset("class struct union".split())
_TAGS = _CLASS | {"enum"}
_BEHIND = frozenset("const volatile throw noexcept".split())  # what stands behind the parameters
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
Tokens = list[str]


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


def _template_end(tokens: Tokens, at: int) -> int | None:
    """Where the `<` behind a `template` closes. In `template<int B = 1 < 2> struct X` it seems not to, as
    one compares: then it is at the first `>` with a declaration behind it, but for that of a list in it."""
    if (end := _close(tokens, at)) is not None:
        return end
    at += 1
    while at < len(tokens):
        if tokens[at] == "(":
            at = _close(tokens, at) or len(tokens)
        elif tokens[at] == "template" and tokens[at + 1 : at + 2] == ["<"]:
            at = _template_end(tokens, at + 1) or len(tokens)
        elif tokens[at] == ">" and re.match(r"[^\W\d]", "".join(tokens[at + 1 : at + 2])):
            behind = at + 1
            while tokens[behind : behind + 1] in (["const"], ["volatile"]):
                behind += 1
            if behind == at + 1 or tokens[behind : behind + 1] not in ([","], [">"], ["*"], ["&"]):
                return at
        at += 1
    return None


def _scope_sign(tokens: Tokens, at: int) -> int | None:
    """Where the `::` ahead of the name at `at` is, if there is one. A `template` may stand between
    them, as in `A::template B<int>`."""
    before = at - 1 - (tokens[at - 1 : at] == ["template"])
    return before if before >= 0 and tokens[before] == "::" else None


def _is_name(token: str) -> bool:
    return token not in _KEYWORDS and re.match(r"[^\W\d]", token) is not None


class ClassName(NamedTuple):
    """The name that a class has in its head, and where it begins and ends. `instances` are the names in
    it with arguments behind them, and these, or None if it can't be told where they end."""

    path: Path
    start: int
    end: int
    instances: dict[str, Tokens | None]


def _class_name(tokens: Tokens) -> ClassName | None:
    """That behind the `struct` in a head without its bases, read from there on: from the end, the last
    `>` of `struct X<K < 2>` is that of `K`. A name with another behind it is an attribute, but not if it
    has arguments: of `struct X<Y<8 >> K < 3 && 1 < 2> >` it isn't known where these end."""
    start = next((at + 1 for at in _outside(tokens) if tokens[at] in _TAGS), len(tokens))
    while start < len(tokens):
        path: list[str | None] = []
        instances: dict[str, Tokens | None] = {}
        at = start
        while at < len(tokens) and _is_name(tokens[at]):
            path.append(tokens[at])
            at += 1
            if tokens[at : at + 1] == ["<"]:
                if (end := _close(tokens, at)) is None:  # some `<` or `>` compares
                    rest = tokens[at:]
                    if any(pair == (">", "::") for pair in zip(rest, rest[1:])):  # `X<K < 2>::Inner`
                        others = (a for a, b in zip(rest, rest[1:]) if b == "<" and _is_name(a))
                        return ClassName((None,), start, len(tokens), {**instances, **dict.fromkeys(others)}
                                         | {path[-1]: None})  # fmt: skip
                    return ClassName(tuple(path), start, len(tokens), {**instances, path[-1]: None})
                instances[path[-1]], at = tokens[at + 1 : end], end + 1
            if tokens[at : at + 1] != ["::"]:
                break
            at += 1 + (tokens[at + 1 : at + 2] == ["template"])
        is_last = not any(map(_is_name, tokens[at:])) or tokens[at] in ("sealed", "abstract")
        if path and (is_last or instances):
            return ClassName(tuple(path), start, at, instances if is_last else {**instances, path[-1]: None})
        start = max(at, start + 1)
    return None


def _is_unclear(tokens: Tokens) -> bool:
    """Whether some `<` never closes, as in `Get<1<2>(int)`, or some `>` closes none."""
    tokens = _cut(tokens, ":", "=")
    for at in _outside(tokens):
        if tokens[at] in ("<", ">"):
            return True
        if tokens[at] == "(" and _is_unclear(tokens[at + 1 : _close(tokens, at)]):
            return True
    return False


def _signs(text: str, has_shifts: bool) -> Tokens:
    tokens = _TOKEN.findall(text)
    if has_shifts:
        return tokens
    return [sign for one in tokens for sign in ([">", ">"] if one == ">>" else [one])]


def _read(head: str, has_shifts: bool = False) -> tuple[Tokens, bool]:
    """The tokens of a head, and whether it is a template's. `>>` closes two templates, or it is a
    shift, as every `>>` was before C++11."""
    while label := _LABEL.match(head):
        head = head[label.end() :]
    text = _OPERATOR.sub(lambda m: f" {_operator(m[1])} ", _MARKS.sub(" ", head))
    tokens, is_template = _signs(text, has_shifts), False
    while tokens and tokens[0] in ("template", "export"):
        end = _template_end(tokens, 1) if tokens[1:2] == ["<"] else 0
        if end is None:
            break
        is_template |= end > 2  # `template<>` is one function
        tokens = tokens[end + 1 :]
    return _ungrouped(tokens), is_template


@lru_cache(maxsize=4096)
def _read_once(head: str) -> tuple[tuple[str, ...], bool]:
    tokens, is_template = _read(head, _has_shifts(head))
    return tuple(tokens), is_template


def _read_clear(head: str) -> tuple[Tokens, bool]:
    """`_read` with a `>>` as a shift if some `<` or `>` has no partner else: `X<8 >> 1>::f`."""
    tokens, is_template = _read_once(head)
    return [*tokens], is_template


def _has_shifts(head: str) -> bool:
    if ">>" not in head:
        return False
    return _is_unclear(_read(head)[0]) or _is_chance(_signs(_MARKS.sub(" ", head), True))


def _is_chance(tokens: Tokens) -> bool:
    """Whether each `<` has a partner only by chance if a `>>` closes two, as in `X<Y<8 >> K < 3 && 1 < 2> >`,
    where that closes the `X`. Before C++11 it never did, and `> >` stood where it does now: so none
    of these is expected behind it, nor a `<` that has no name ahead of it."""
    depth, outer, at = 0, 0, 0
    is_behind = is_next = False  # behind such a `>>`, in its declaration or in the next of a list
    while at < len(tokens):
        token = tokens[at]
        if token == "(":
            end = _close(tokens, at) or len(tokens)
            if _is_chance(tokens[at + 1 : end]):
                return True
            at = end
        elif token == "<":
            if (is_behind or is_next) and not _is_name(tokens[at - 1]) and tokens[at - 1] != "template":
                return True
            outer = outer if depth else at
            depth += 1
        elif token == ">>":
            if depth == 2 and tokens[max(outer - 1, 0)] != "template":
                is_behind = True
            depth = max(depth - 2, 0)
        elif token == ">":
            if depth == 2 and (is_behind or is_next and tokens[at + 1 : at + 2] == [">"]):
                return True
            depth = max(depth - 1, 0)
        elif token == "," and not depth and is_behind:
            is_behind, is_next = False, True
        at += 1
    return False


def _template_lists(head: str, has_inner: bool = True) -> Iterator[Tokens]:
    """What stands between the `<` and `>` behind each `template` in a head, or all that is behind the `<`
    if it never closes. One in another, of a parameter that is a template, comes too if it `has_inner`."""
    if "template" not in head:
        return
    tokens, last = _signs(_MARKS.sub(" ", head), _has_shifts(head)), 0
    for at, token in enumerate(tokens):
        if token == "template" and tokens[at + 1 : at + 2] == ["<"] and (has_inner or at >= last):
            end = _template_end(tokens, at + 1)
            last = max(last, len(tokens) if end is None else end)
            yield tokens[at + 2 : end]


def _ungrouped(tokens: Tokens) -> Tokens:
    """The tokens without what a compiler is told of a declaration, as by `__declspec(...)`. Of what
    gives a type, as `decltype(...)`, the word stays, or a name behind it would be the type."""
    kept, at = [], 0
    while at < len(tokens):
        if tokens[at] in _WITH_GROUP and tokens[at + 1 : at + 2] == ["("]:
            kept += [tokens[at]] if tokens[at] in _TYPE_OF else []
            at = (_close(tokens, at + 1) or len(tokens)) + 1
        else:
            kept.append(tokens[at])
            at += 1
    return kept


def _behind_templates(head: str) -> Iterator[Tokens]:
    """The two signs behind each `template` in a head, but for one that only says that a member is a
    template, as in `A::template B<T>`. The text of a header may end and go on between them."""
    tokens = _ungrouped(_TOKEN.findall(_MARKS.sub(" ", head)))
    for at, token in enumerate(tokens):
        if token == "template" and tokens[max(at - 1, 0)] not in ("::", ".", "->"):
            yield tokens[at + 1 : at + 3]


def _is_nameless(head: str, is_scope: bool) -> bool:
    """Whether a head in which no name was found may still be that of a function, whose name another
    compiler knows as a word of its language: `int final(int x)`, and `int typeof(int x)`, which is
    not the type that `typeof(x) y` has, as nothing is behind it. `is_scope` says that it reads as
    that of a class or a namespace, as `struct S alignas(int x)` does. What is right behind a `struct`
    or another such group is no name of a function: `struct __declspec(align(16)) {` has none."""
    if not is_scope and "(" in _cut(_read(head)[0], ":"):
        return True
    tokens = _cut(_TOKEN.findall(_MARKS.sub(" ", head)), ":")
    of_tag = 0  # where the groups behind a `struct` end
    for at in _outside(tokens) if is_scope else range(len(tokens)):
        if tokens[at] in _TAGS:
            of_tag = at + 1
        if tokens[at] in _WITH_GROUP and tokens[at + 1 : at + 2] == ["("]:
            end = (_close(tokens, at + 1) or len(tokens)) + 1
            if of_tag == at:
                of_tag = end
                continue
            behind = "".join(tokens[end:][:1])
            if not re.match(r"\w|[*&:(]", behind) or behind in _BEHIND:
                return True
    return False


def _is_instance_head(head: str) -> bool:
    """Whether some `template` in a head has no parameters, as `template<> int h(int)` and
    `template int h(int)`."""
    return any(signs[:1] != ["<"] or signs == ["<", ">"] for signs in _behind_templates(head))


def _operator(text: str) -> str:
    """The sign of an operator, or nothing for the type that a conversion gives."""
    sign = "".join(text.split())
    is_type = re.match(r"\w", sign) and not re.fullmatch(r"(?:new|delete)(?:\[\])?", sign)
    return operator_name("" if is_type else sign)
