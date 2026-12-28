"""Which functions and variables the head of a declaration in C++ names, for `definition_scan` and
those that compare what heads say. A declarator may stand in as many parentheses as its author likes, and
what stands in others is a parameter, whose name is that of no function.
"""
from __future__ import annotations

from collections.abc import Iterator

from core.cxx.head_tokens import (
    _CLASS, _SPECIFIERS, _TYPE_OF, Tokens, _close, _cut, _is_instance_head, _is_name, _is_unclear, _open,
    _outside, _read, _scope_sign,
)  # fmt: skip
from core.cxx.symbol_scopes import Path

_DECLARATOR = _SPECIFIERS | {"*", "&"}
_AHEAD_OF_OWN = _DECLARATOR | _TYPE_OF | {"("}
# That of a function up to its name, what it takes, or None if this is in doubt, and what is behind.
Head = tuple[Tokens, Tokens | None, Tokens]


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


def _parameter_name(tokens: Tokens) -> str | None:
    """The name that a parameter has in the declarator behind its type, if it has one. In `(*)(int x)` the
    `x` is that of another."""
    at = 0
    while at < len(tokens):
        is_named = any(map(_is_name, tokens[at + 1 : at + 2]))
        if (member := _to_member(tokens, at)) is not None:
            at = member
        elif tokens[at] not in _AHEAD_OF_OWN and not (is_named and tokens[at][:2] == "__"):  # `* __restrict p`
            return tokens[at] if _is_name(tokens[at]) and not is_named else None
        at += 1
    return None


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


def _called(behind: Tokens) -> tuple[Tokens, Tokens] | None:
    """What a function takes, and what is behind that, if its parameters stand here."""
    end = _close(behind, 0) if behind[:1] == ["("] else None
    return None if end is None else (behind[1:end], behind[end + 1 :])


def _inner_heads(tokens: Tokens, outer: tuple[Tokens, Tokens] | None) -> Iterator[Head]:
    """The function that the inside of a declarator's parentheses names. `outer` is what `_called`
    tells of the place behind them: `(V::f)(int a)` has its parameters there, `(*f(int a))(int)` not."""
    at = next((at for at in _outside(tokens) if tokens[at] == "("), len(tokens))
    ahead, end = tokens[:at], _close(tokens, at) if at < len(tokens) else None
    found = _last_name(ahead)
    if not _is_ahead_of_name(ahead[: found[1]] if found else ahead):  # these are parameters
        return
    if any(ahead[one] in ("*", "&") for one in _outside(ahead)):  # what is behind is what this gives
        outer = None
    if found and end is not None:
        yield ahead, tokens[at + 1 : end], tokens[end + 1 :]
    elif found and outer:
        yield ahead, *outer
    elif end is not None:
        yield from _inner_heads(tokens[at + 1 : end], _called(tokens[end + 1 :]) or outer)


def _is_instance(tokens: Tokens, path: Path) -> bool:
    """Whether some part of the name has the arguments of a template behind it, as `h<int>` has. A
    `static` one is no more local than a declaration ahead of it, `template<> int h<int>(int);`, says."""
    return None in path or any(pair[0] in path and pair[1] == "<" for pair in zip(tokens, tokens[1:]))


def _functions(tokens: Tokens) -> Iterator[Path]:
    """The names of functions that a head without its body may be that of, and never that of a parameter.
    A name before parentheses with nothing ahead of it may be that of the function or its type, as in
    `V::T (V::m(int a))`: both are given then. It surely is the type in `S (*f(int a))(int)`, and in
    `S (*f(int a))`, as no compiler takes `*f` for a parameter."""
    tokens = [token for token in _cut(tokens, ":", "=") if token != '"']
    for at in _outside(tokens):
        if tokens[at] not in ("(", "<") or tokens[max(at - 1, 0)] in (")", "]"):  # behind a declarator
            continue
        found, end = _last_name(tokens[:at]), _close(tokens, at)
        if tokens[at] == "<" and found:  # it never closes: `Get<1<8>>A<2>(int)`
            yield found[0]
        if end is None or tokens[at] == "<":
            continue
        inside, behind = tokens[at + 1 : end], tokens[end + 1 : end + 2]
        is_sure = not found or behind in (["("], ["["])
        if not is_sure and not _is_alone(tokens, found):  # `int f(...)`
            yield found[0]
            continue
        is_sure |= inside[:1] in (["*"], ["&"], ["("]) or _to_member(inside, 0) is not None
        names = [*_inner_functions(inside, behind == ["("], is_sure)]
        if found and not (is_sure and names):
            yield found[0]
        yield from names


def _inner_functions(tokens: Tokens, is_called: bool, is_sure: bool) -> Iterator[Path]:
    """The same of what stands in the parentheses of a declarator, if it `is_sure` that these are no
    parameters. `is_called` says that those of the function stand behind them: `(*f)(int a)` has none."""
    start = next((at for at in _outside(tokens) if tokens[at] == "("), len(tokens))
    found, end = _last_name(tokens[:start]), _close(tokens, start) if start < len(tokens) else None
    ahead = tokens[: found[1] if found else start]
    if len(_cut(tokens, ",")) < len(tokens) or not (is_sure or _is_ahead_of_name(ahead)):
        return
    is_called &= {"*", "&"}.isdisjoint(ahead[at] for at in _outside(ahead))  # else it is what this gives
    behind = [] if end is None else tokens[end + 1 : end + 2]
    if found and (is_called if end is None else is_sure or behind not in (["("], ["["])):
        yield found[0]  # `S (*done)(int)` is a parameter
    elif not found and end is not None:
        yield from _inner_functions(tokens[start + 1 : end], behind == ["("] or is_called, is_sure)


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
    says that it stands in an `extern "C" {`. If the head `_is_unclear`, each word is one."""
    tokens = _read(head)[0]
    is_c = is_hidden and (is_c or '"' in (tokens[at] for at in _outside(tokens)))
    if not (is_c or _is_instance_head(head)):
        return
    if _is_unclear(head):
        yield from tokens
        return
    for one in _declarators([token for token in tokens if token != '"']):
        if is_c or "(" in one:  # `extern "C" F h;` declares a function by a typedef
            yield from (path[-1] for path in _declared(one))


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
