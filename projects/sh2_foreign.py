"""Which names in a C file of an SH-2 game stand for code of another file, without a shared header.

C89 lets a function be used that nothing declares, and lets a declaration hide: in parentheses,
behind another name, inside a function, or in a statement that GNU C takes as a value. A definition
hides one too, if only a branch of `#if` has it that the compiler does not take.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Collection, Iterator, Sequence

from projects.sh2_branches import Given, Group
from projects.sh2_c_text import Token
from projects.sh2_compiler_names import is_built_in
from projects.sh2_declared import (
    KEYWORDS,
    OPERATORS,
    STATEMENTS,
    TYPE_WORDS,
    Names,
    behind,
    declared,
    file_level,
    function_of,
    function_types,
    opened,
    specifiers,
    text_at,
    typedefs,
    without_attributes,
)

_TYPEOF = ("typeof", "__typeof__", "__typeof")
_SOME_FUNCTION = "typeof a function"  # no name of C can be this


@dataclass
class _File:
    """What a source file and its headers give. `types` and `functional` are the names of types in
    any branch, `named` the same with their branches, and `known` functions of other files."""

    types: set[str]
    functional: set[str]
    named: Given
    own: Given
    known: set[str]
    variables: Given


def foreign_names(
    tokens: Sequence[Token], shared: Names, usable: Collection[str], groups: Collection[Group] = ()
) -> Iterator[tuple[Token, str]]:
    """Names in a source file that stand for code of another file without a shared header:
    prototypes, and calls that nothing declares. `shared` is what the headers give, `usable` what
    the compiler itself knows, and `groups` the branches of which one is always taken."""
    tokens = without_attributes(tokens)
    named = Given(shared.types, groups)
    for name in typedefs(tokens):
        named.add(name.text, name.branch)
    types = shared.types | {name.text for name in typedefs(tokens)} | {_SOME_FUNCTION}
    functional = function_types(tokens, shared.function_types) | {_SOME_FUNCTION}
    parts, own = file_level(tokens, types), Given((), groups)
    for head, body in parts:
        if body is not None and (name := function_of(head, types)):
            own.add(name.text, name.branch | body[0].branch)
    known = shared.functions | set(usable)
    file = _File(types, functional, named, own, known, Given(shared.variables, groups))
    for head, body in parts:
        # If only some branch has the body, the rest of the head declares the function without it.
        if head[0].text == "typedef" or body is not None and body[0].branch <= head[0].branch:
            continue
        for name, is_function in declared(_plain_types(head, file), types, functional):
            if not is_function:
                file.variables.add(name.text, name.branch)
            elif not own.covers(name.text, name.branch):
                yield name, f"{name.text} is declared here, but defined in another file"
    for head, body in parts:
        if body is not None:
            variables = file.variables.copy()
            for token in head:
                if token.kind == "name" and token.text not in own:
                    variables.add(token.text, token.branch)
            yield from _in_function(body, file, variables)


def _in_function(body: Sequence[Token], file: _File, variables: Given) -> Iterator[tuple[Token, str]]:
    prototypes: set[int] = set()
    statements = [s for block in _blocks(body) for s in _statements(_plain_types(block, file))]
    for statement in statements:
        first = statement[0]
        if first.text in STATEMENTS or first.text in ("typedef", *OPERATORS):
            continue
        after = text_at(statement, 1)
        if first.text not in file.types and (
            first.text in variables and after == "*"
            or (first.text in file.known or first.text in file.own) and after == "("
        ):
            continue  # a product or a call, and no type
        if not specifiers(statement, file.types)[1]:
            continue
        for name, is_function in declared(statement, file.types, file.functional):
            if not is_function:
                variables.add(name.text, name.branch)
                continue
            prototypes.add(id(name))
            if not file.own.covers(name.text, name.branch):
                yield name, f"{name.text} is declared inside a function"
    for at, token in enumerate(body):
        if token.kind != "name" or id(token) in prototypes or not _is_called(body, at):
            continue
        before = body[at - 1]
        is_member = before.text == "." or (
            before.text == ">" and before.is_joined and text_at(body, at - 2) == "-"
        )
        if is_member or token.text in KEYWORDS or token.text in file.known or is_built_in(token.text):
            continue
        if not any(given.covers(token.text, token.branch) for given in (file.own, variables, file.named)):
            yield token, f"{token.text} is called, but no shared header declares it"


def _is_called(body: Sequence[Token], at: int) -> bool:
    """Whether the name at `at` is called, as `name(1)` or as `(name)(1)`."""
    before, after = at - 1, at + 1
    while text_at(body, after) == ")" and body[before].text == "(":
        before, after = before - 1, after + 1
    if text_at(body, after) != "(" or after == at + 1:
        return text_at(body, after) == "("
    first = body[before]  # `if (name) (...)` is no call
    return first.text == "return" or first.kind != "name" and first.text not in (")", "]")


def _plain_types(tokens: Sequence[Token], file: _File) -> list[Token]:
    """`tokens` with a type in the place of each `__typeof__(...)`: one of functions for that of a
    function, and `int` for any other, since only this difference matters here."""
    found, at = [], 0
    while at < len(tokens):
        token, end = tokens[at], at + 1
        if token.text in _TYPEOF and text_at(tokens, end) == "(":
            end = behind(tokens, end)
            inner = [t.text for t in tokens[at + 1 : end] if t.text not in ("(", ")", "*", "const")]
            is_function = len(inner) == 1 and any(
                inner[0] in names for names in (file.functional, file.known, file.own)
            )
            token = token._replace(text=_SOME_FUNCTION if is_function else "int")
        found.append(token)
        at = end
    return found


def _blocks(body: Sequence[Token]) -> Iterator[list[Token]]:
    """`body` with `(0)` for each `({ ... })` of GNU C, and then the inside of each of these, which
    may hold others. They can stand wherever a value can, also in `sizeof` and in a declaration."""
    waiting = [body]
    while waiting:
        tokens, found, at = waiting.pop(), [], 0
        while at < len(tokens):
            found.append(tokens[at])
            if tokens[at].text == "(" and text_at(tokens, at + 1) == "{":
                end = behind(tokens, at + 1)
                waiting.append(tokens[at + 1 : end])
                found.append(Token("number", "0", tokens[at].line))
                at = end
            else:
                at += 1
        yield found


def _statements(body: Sequence[Token]) -> Iterator[list[Token]]:
    """The pieces of a function between `{`, `}` and `;`, without looking into parentheses. A type
    with its members stays in one piece, and so does a declaration with its initial values."""
    statement, at = [], 0
    while at < len(body):
        token = body[at]
        is_value = token.text == "{" and bool(statement) and statement[-1].text == "="
        if token.text in TYPE_WORDS and opened(body, at) is not None:
            end = at
            while body[end].text != "{":
                end += 1
            end = behind(body, end)
        else:
            end = behind(body, at) if token.text in ("(", "[") or is_value else at + 1
        if token.text in ("{", "}", ";") and not is_value:
            if statement:
                yield statement
            statement = []
        else:
            statement += body[at:end]
        at = end
    if statement:
        yield statement
