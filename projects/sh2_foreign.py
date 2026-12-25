"""Which names in a C file of an SH-2 game stand for code of another file, without a shared header.

C89 lets a function be used that nothing declares, and lets a declaration hide: in parentheses,
behind another name or `__typeof__`, inside a function, or in a statement that GNU C takes as a
value. A call hides in an array's size or an enum, and behind a name that means something else
elsewhere. So the text is read in its order here, with what each name stands for at each place.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Collection, Iterable, Iterator, Sequence

from projects.sh2_branches import Branch, Given, Group
from projects.sh2_c_text import Token
from projects.sh2_compiler_names import COMPILER_TYPES
from projects.sh2_declared import Names, file_level, function_of, typedefs, without_attributes
from projects.sh2_reader import FILE, Reader
from projects.sh2_scopes import PLAIN, Scope
from projects.sh2_splits import per_branch

_ANY_FUNCTION = ("(?",)


@dataclass(frozen=True)
class Shared:
    """What the headers of a game declare: the names, and what each of them stands for."""

    names: Names
    scope: Scope
    members: dict[str, set[str]]  # of every struct and union, by the member's name


def read_shared(headers: Iterable[Sequence[Token]]) -> Shared:
    """All headers together, whichever branches of `#if` they have. They are read twice, because a
    declaration may use a type of a header that comes later in this order."""
    texts = [[token._replace(branch=Branch()) for token in tokens] for tokens in headers]
    names, scope, members = Names(types=set(COMPILER_TYPES)), Scope(), {}
    for name in COMPILER_TYPES:
        scope.add(name, Branch(), PLAIN, is_type=True)
    for _ in range(2):
        scope, members = Scope(scope), {}
        reader = Reader(members)
        for tokens in texts:
            names.add(tokens)
            for head, _ in file_level(tokens, names.types):
                reader.declaration(head, scope, FILE)
    return Shared(names, scope, members)


def foreign_names(
    tokens: Sequence[Token], shared: Shared, usable: Collection[str], groups: Collection[Group] = ()
) -> Iterator[tuple[Token, str]]:
    """Names in a source file that stand for code of another file without a shared header:
    prototypes, and calls that nothing declares. `usable` is what the compiler itself knows, and
    `groups` the branches of which one is always taken."""
    whole, groups = per_branch([t for t in tokens if t.text != "__extension__"], groups)
    tokens = without_attributes(whole)
    types = shared.names.types | {name.text for name in typedefs(tokens)}
    parts, own = file_level(tokens, types), Given((), groups)
    outer = Scope(shared.scope, groups)
    for name in usable:
        outer.add(name, Branch(), _ANY_FUNCTION)
    for head, body in parts:
        if body is not None and (name := function_of(head, types)):
            own.add(name.text, name.branch | body[0].branch)
            outer.add(name.text, name.branch | body[0].branch, _ANY_FUNCTION)
    scope, reader = Scope(outer), Reader(dict(shared.members), own)
    for head, body in parts:
        # If only some branch has the body, the rest of the head declares the function without it.
        if body is not None and body[0].branch <= head[0].branch:
            reader.function(head, body, scope)
        else:
            reader.declaration(head, scope, FILE)
    for values in _attribute_values(whole):
        reader.expression(values, scope)
    yield from reader.found


def _attribute_values(tokens: Sequence[Token]) -> Iterator[list[Token]]:
    """What stands in `__attribute__((aligned(...)))`, which `without_attributes` leaves out."""
    values, depth, is_attribute = [], 0, False
    for token in tokens:
        if token.text in ("__attribute__", "__attribute"):
            values, depth, is_attribute = [], 0, True
        elif is_attribute:
            depth += (token.text == "(") - (token.text == ")")
            values += [token] if depth > 2 else []
            is_attribute = depth > 0
            if not is_attribute:
                yield values
