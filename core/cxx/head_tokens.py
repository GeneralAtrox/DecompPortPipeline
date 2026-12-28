"""The tokens of the head of a declaration in C++, and which of them stand in brackets, for
`definition_scan`. The text is one that a preprocessor wrote, without comments, its literals empty.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache
from typing import NamedTuple

from core.cxx.head_angles import (
    _BASIC, _CLASS, _CONTROL, _SPECIFIERS, _TAGS, _TYPE_OF, _WITH_GROUP, LESS, MORE, Angles, Tokens,
    _is_name, doubtful,
)  # fmt: skip
from core.cxx.symbol_scopes import Path, operator_name

OWN, HEADER = "\x01", "\x02"  # stand before the text of the source and before that of a header
_MARKS = re.compile(f"[{OWN}{HEADER}]")
_OPERATOR = re.compile(
    r"\boperator\b\s*(\(\s*\)|\[\s*\]|(?:new|delete)\b(?:\s*\[\s*\])?|->\*?|<=>|<<=|>>=|<<|>>|&&|\|\|"
    r"|\+\+|--|[-+*/%^&|=!<>]=|[-+*/%^&|~!=<>,]|\"\s*\"\s*\w*)"
)
_TOKEN = re.compile(r"\w+(?:@\w*)?|::|->|>>|<<|[<>=!]=|\S")
# `public:` too. In `struct : V {` and `int : 3;` the word is that of a type without a name.
_LABEL = re.compile(rf"\s*(?!(?:{'|'.join(sorted(_TAGS | _BASIC))}|case|default|try)\b)\w+\s*:(?!:)")
_AHEAD = _SPECIFIERS | _WITH_GROUP | {"(", "template", "export"}  # what is no name and no type
_BEHIND = frozenset("const volatile throw noexcept".split())  # what stands behind the parameters


def _close(tokens: Tokens, at: int) -> int | None:
    """Where the bracket at `at` closes. `Angles` told which `<` and `>` compare: these are `LESS` and
    `MORE`, and no brackets here."""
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


def _scope_sign(tokens: Tokens, at: int) -> int | None:
    """Where the `::` ahead of the name at `at` is, if there is one. A `template` may stand between
    them, as in `A::template B<int>`."""
    before = at - 1 - (tokens[at - 1 : at] == ["template"])
    return before if before >= 0 and tokens[before] == "::" else None


class ClassName(NamedTuple):
    """The name that a class has in its head, and where it begins and ends. `instances` are the names in
    it with arguments behind them, and these, or None if it can't be told where they end."""

    path: Path
    start: int
    end: int
    instances: dict[str, Tokens | None]


def _class_name(tokens: Tokens) -> ClassName | None:
    """That behind the `struct` in a head without its bases, read from there on. A name with another behind
    it is an attribute, but not if it has arguments: of a head that `_is_unclear` it isn't known where
    these end."""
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


def _plain(head: str) -> str:
    """The text without its marks and labels, each operator that has a sign as one word."""
    head = _MARKS.sub(" ", head)
    while label := _LABEL.match(head):
        head = head[label.end() :]
    return _OPERATOR.sub(lambda m: f" {operator_name(''.join(m[1].split()))} ", head)


def _signs(text: str, has_shifts: bool) -> Tokens:
    tokens = _TOKEN.findall(text)
    if has_shifts:
        return tokens
    return [sign for one in tokens for sign in ([">", ">"] if one == ">>" else [one])]


class _Head(NamedTuple):
    """The tokens of a whole head, and those without the types that conversions give. `has_values` says that
    some parentheses can only be read as those behind a variable, so that no function has the head."""

    tokens: tuple[str, ...]
    named: tuple[str, ...]
    is_unclear: bool
    has_values: bool


@lru_cache(maxsize=4096)
def _head_once(head: str) -> _Head:
    """The one reading of a head, that all go by. Each `>>` is a shift, as in C++98, if the head can be read so
    at all, and else closes two templates."""
    text = _plain(head)
    tokens, is_unclear, has_values = _signs(text, True), False, False
    if not {"<", ">", ">>"}.isdisjoint(tokens):
        found, has_values = _found(text, ">>" in tokens)
        tokens, is_unclear = found or tokens, found is None
    return _Head(tuple(tokens), tuple(_without_conversions(tokens)), is_unclear, has_values)


def _found(text: str, may_close: bool) -> tuple[Tokens | None, bool]:
    for has_values in (False, True):
        for has_shifts in (True, False)[: 1 + may_close]:
            angles = Angles(_signs(text, has_shifts), has_values)
            if angles.is_whole() or angles.is_lost:
                return angles.reading(), has_values
    return None, False


def _is_unclear(head: str, has_body: bool = False) -> bool:
    """Whether it can't be told which `<` and `>` of a head are brackets, as in `Get<1<2(int)`, or in one that
    can be read in two ways. Then nothing that its tokens say may be taken for certain."""
    found = _head_once(head)
    return found.is_unclear or has_body and found.has_values


def _tokens(head: str) -> Tokens:
    """All tokens of a head, with `LESS` and `MORE` for the signs that compare."""
    return [*_head_once(head).named]


def _as_text(tokens: Tokens) -> str:
    """Tokens of a head as a text that is read as they were."""
    return " ".join({LESS: "<", MORE: ">"}.get(token, token) for token in tokens)


def _conversion_end(tokens: Tokens, at: int) -> int:
    """Where the type ends that a conversion gives, whose `operator` is ahead of a place."""
    while at < len(tokens) and (tokens[at] in ("::", "*", "&", "<") or re.match(r"\w", tokens[at])):
        has_group = tokens[at] in _WITH_GROUP and tokens[at + 1 : at + 2] == ["("]
        end = _close(tokens, at + has_group) if has_group or tokens[at] == "<" else at
        at = (at if end is None else end) + 1
    return at


def _without_conversions(tokens: Tokens) -> Iterator[str]:
    at = 0
    while at < len(tokens):
        is_conversion = tokens[at] == "operator"
        yield operator_name("") if is_conversion else tokens[at]
        at = _conversion_end(tokens, at + 1) if is_conversion else at + 1


def _conversion(head: str) -> Tokens | None:
    """The type that the conversion gives which a head is that of, if it is. One that is called in brackets, as
    in `S<sizeof(g.operator char())>::operator int()`, is another. The name may stand in parentheses."""
    tokens = _cut([*_head_once(head).tokens], ":", "=")
    while tokens:
        outside = [*_outside(tokens)]
        if (at := next((at + 1 for at in outside if tokens[at] == "operator"), None)) is not None:
            return _ungrouped(tokens[at : _conversion_end(tokens, at)])
        groups = (at for at in outside if tokens[at] == "(" and tokens[max(at - 1, 0)] not in _WITH_GROUP)
        if (start := next(groups, None)) is None:
            break
        if not {tokens[at] for at in outside if at < start} <= _AHEAD:  # what is inside are parameters
            break
        tokens = tokens[start + 1 : _close(tokens, start)]  # `(S::operator int)()`
    return None


@lru_cache(maxsize=4096)
def _read_once(head: str) -> tuple[tuple[str, ...], bool]:
    tokens, is_template = _tokens(head), False
    while tokens and tokens[0] in ("template", "export"):
        end = _close(tokens, 1) if tokens[1:2] == ["<"] else 0
        if end is None:
            break
        is_template |= end > 2  # `template<>` is one function
        tokens = tokens[end + 1 :]
    return tuple(_ungrouped(tokens)), is_template


def _read(head: str) -> tuple[Tokens, bool]:
    """The tokens of a head without the lists ahead of it, and whether it is a template's."""
    tokens, is_template = _read_once(head)
    return [*tokens], is_template


def _template_lists(head: str, has_inner: bool = True) -> Iterator[Tokens]:
    """What stands between the `<` and `>` behind each `template` in a head, or all that is behind the `<`
    if it never closes. One in another, of a parameter that is a template, comes too if it `has_inner`."""
    if "template" not in head:
        return
    tokens, last = _tokens(head), 0
    for at, token in enumerate(tokens):
        if token == "template" and tokens[at + 1 : at + 2] == ["<"] and (has_inner or at >= last):
            end = _close(tokens, at + 1)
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
    tokens = _cut(_tokens(head), ":")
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
