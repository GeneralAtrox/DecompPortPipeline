"""What each name in the C of an SH-2 game stands for at the place where it is used.

A name holds from its declaration to the end of its block, so one in another block or further down
says nothing. What it stands for is kept as a shape, from the outside in: `*` for a pointer, `[` for
an array, `(` for a function, and nothing for any other value. `int (*table[2])(int)` is `[*(`, and
`?` stands for all that is not known.
"""
from __future__ import annotations

from typing import Collection, Iterable, NamedTuple

from projects.sh2_branches import Branch, Group, excludes, is_covered

Shapes = frozenset[str]  # one for each way that a name may be declared in the branches of `#if`
PLAIN, UNKNOWN = Shapes({""}), Shapes({"?"})
SOME_VALUE = Shapes({"*?"})  # no function, but maybe a pointer to one


class Meaning(NamedTuple):
    branch: Branch
    is_type: bool
    shapes: Shapes


class Scope:
    """The names of one block or file, and behind them those around it."""

    def __init__(self, outer: Scope | None = None, groups: Collection[Group] = ()) -> None:
        self._outer, self._groups = outer, groups or (outer._groups if outer else ())
        self._names: dict[str, list[Meaning]] = {}

    def add(self, name: str, branch: Branch, shapes: Iterable[str], is_type: bool = False) -> None:
        self._names.setdefault(name, []).append(Meaning(branch, is_type, Shapes(shapes)))

    def find(self, name: str, branch: Branch) -> list[Meaning | None]:
        """All that `name` may stand for in `branch`, with None if it may be undeclared there."""
        found: list[Meaning | None] = []
        scope: Scope | None = self
        while scope:
            found += [m for m in scope._names.get(name, ()) if not excludes(m.branch, branch)]
            if found and is_covered([m.branch for m in found if m], branch, self._groups):
                return found
            scope = scope._outer
        return [*found, None]


def pointed(shapes: Iterable[str]) -> Shapes:
    """The shape of `*x` and `x[0]`. A function gives itself."""
    return Shapes(s if s[:1] in ("(", "?", "") else s[1:] for s in shapes)


def result(shapes: Iterable[str]) -> Shapes:
    """The shape of `x()`."""
    return Shapes(s[1:] if s[:1] == "(" else s[2:] if s[:2] == "*(" else "?" for s in shapes)


def as_value(shapes: Iterable[str]) -> Shapes:
    """The shape as a parameter or in arithmetic, where arrays and functions become pointers."""
    return Shapes(f"*{s}" if s[:1] == "(" else f"*{s[1:]}" if s[:1] == "[" else s for s in shapes)
