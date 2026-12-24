"""What a name in a text of C++ stands for, looked up in what `written_scopes` found declared. The
members of `X<int>` are those of the template `X` with `int` for its parameter, unless the text has
another `X` for some arguments: what is different there is not told, so such members stay open.
"""
from __future__ import annotations

import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager

from core.head_tokens import Tokens
from core.symbol_scopes import Path
from core.symbol_types import Type
from core.written_scopes import Declarations, Declared, Place

Names = tuple[tuple[str | None, tuple | None], ...]
_MOST = 64  # of the scopes that one name may stand for, and of the names that lead to one
_MOST_INSTANCES = 4096  # of what is read for arguments of templates: each may lead to more


def size(one: Type) -> int:
    return 1 + sum(map(size, one)) if isinstance(one, tuple) else 1


def _is_dependent(names: Names) -> bool:
    """Whether some argument of a template is open."""
    def is_open(one: Type) -> bool:
        return isinstance(one, tuple) and (one[:1] == ("?",) or any(map(is_open, one)))

    return any(one is None or is_open(one) for _, arguments in names for one in arguments or ())


def _path(names: Names) -> Path:
    return tuple(name for name, _ in names)


class Lookup(Declarations):
    """A name is looked up from `scope`, where it stands, outwards. Of what stands at no known
    `place`, such as the head of a function, it is not known what was declared ahead of it, so there
    each scope around may be meant. `Types` reads the types that this asks for."""

    def __init__(self, codes: Iterable[str]) -> None:
        """`codes` are the readings of the text, without comments, its literals empty."""
        super().__init__(codes)
        self.known: dict[tuple[Declared, Names], Type] = {}
        self.lock, self.depth, self.instances = threading.RLock(), 0, 0
        self.scope: Names | None = ()  # None if it can't be told
        self.place: Place | None = None

    def _base(self, tokens: Tokens) -> tuple[Type, int]:
        raise NotImplementedError

    def _names(self, tokens: Tokens, at: int) -> tuple[Names, bool, int]:
        raise NotImplementedError

    def declared(self, base: Type, tokens: Tokens) -> Type:
        raise NotImplementedError

    @contextmanager
    def _at(self, scope: Names | None, place: Place | None = None) -> Iterator[None]:
        with self.lock:
            before = self.scope, self.place
            self.scope, self.place = scope, place
            try:
                yield
            finally:
                self.scope, self.place = before

    def _told(self, name: str, one: Declared, owner: Names) -> Type:
        """What a declaration in the scope `owner` says of a name. One that leads to itself, or too
        far, tells nothing. A parameter is the argument that the owner has for it."""
        if one.kind == "open":
            arguments = owner[-1][1] or ()
            if one.index is not None and one.index < len(arguments):
                return arguments[one.index]
            return "?", ((name, None),)
        if (key := (one, owner)) not in self.known:
            self.known[key] = "?", ((name, None),)
            self.instances += any(arguments is not None for _, arguments in owner)
            self.depth += 1
            if self.depth <= _MOST and self.instances <= _MOST_INSTANCES:
                with self._at(owner, one.place):
                    self.known[key] = self.declared(self._base(list(one.base))[0], list(one.tail))
            self.depth -= 1
        return self.known[key]

    def _is_before(self, place: Place, is_whole: bool = False) -> bool:
        return self.place is None or place[0] == self.place[0] and (is_whole or place < self.place)

    def _members(self, owner: Names, name: str, is_whole: bool = False,
                 seen: frozenset[Path] = frozenset()) -> tuple[set[Type], bool]:  # fmt: skip
        """What a name is in a scope, and whether that says it itself, or a class that it is made
        from, and no `using namespace` in it. `is_whole` says that this is a class that is asked for
        its member from outside: then the place does not matter, and it has no parameters. From
        inside, a class that depends on a parameter may be passed over, as compilers differ."""
        path, found, unknown = _path(owner), set(), ("?", ((name, None),))
        is_varied = not self.varied.isdisjoint(path)
        for one in self.named.get(name, ()):
            if one.scope != path or not self._is_before(one.place, is_whole):
                continue
            if one.kind in ("class", "space"):
                found.add(("C", (*owner, (name, None))))
            elif one.kind != "open" or not is_whole:
                found.add(unknown if is_varied else self._told(name, one, owner))
        if found:
            return found, True
        if path in seen:
            return (set(), False) if path in self.spaces else ({unknown}, True)
        seen |= {path}
        inside = owner if is_whole else tuple((one, None) for one in path)
        for base in self.bases.get(path, ()):
            if not self._is_before(base.place, is_whole):  # what stands in the head of the class itself
                continue
            told = None if is_varied else self._told("", base, inside)
            if told is None or told[0] != "C" or not is_whole and _is_dependent(told[1]):
                found.add(unknown)
            else:
                found |= self._members(told[1], name, True, seen)[0]
        if found:
            return found, True
        for place, space in self.opened.get(path, ()):
            if not self._is_before(place):
                continue
            told = {("C", (*owner, ("", None)))}
            if space != ("",):
                with self._at(owner, place):
                    told = self._named(*self._names(list(space), 0)[:2])
            for one in told:
                found |= self._members(one[1], name, False, seen)[0] if one[0] == "C" else {unknown}
        return found, False

    def _lookup(self, name: str) -> set[Type]:
        """What a name without its scopes may be."""
        found: set[Type] = set()
        for end in range(len(self.scope), -1, -1) if self.scope is not None else ():
            here, is_own = self._members(self.scope[:end], name)
            found |= here
            if is_own and self.place is not None:
                break
        return found

    def _named(self, names: Names, is_global: bool = False, is_tagged: bool = False) -> set[Type]:
        """What a name with its scopes may be. Ahead of a `::` it can only be a class or a namespace."""
        found: set[Type] = set()
        for index, (name, arguments) in enumerate(names):
            if index:
                owners = {one[2] if one is not None and one[0] == "Q" else one for one in found}
                found = set()
                for one in owners:
                    if one is None or one[0] == "?":
                        found.add(("?", names))
                    elif one[0] == "C":
                        found |= self._members(one[1], name, _path(one[1]) not in self.spaces)[0]
            else:
                found = self._members((), name)[0] if is_global else self._lookup(name)
                if is_tagged and len(names) == 1:  # `struct V` is no typedef, and may declare it
                    found = {one for one in found if one is not None and one[0] == "C" and one[1][-1][0] == name}
                    found = found or {("C", (*self._space(), (name, None)))}
            if arguments is not None:
                found = {
                    ("C", (*one[1][:-1], (name, arguments)))
                    if one is not None and one[0] == "C" and one[1][-1] == (name, None) else ("?", names)
                    for one in found
                }  # fmt: skip
        found = {("?", names) if one is None else one for one in found}
        return found if 0 < len(found) <= _MOST else {("?", names)}

    def _instance(self, one: Type) -> Type:
        """The type with the arguments that a template has in the scopes around, where it is written
        without them: `X` in `X<int>` is that. If there are none, they may be any."""
        if one is None or one[0] != "C":
            return one
        names, around = [], self.scope or ()
        for end, (name, arguments) in enumerate(one[1], 1):
            path = _path(one[1][:end])
            if arguments is None and path in self.templates:
                arguments = around[end - 1][1] if _path(around[:end]) == path else None
                arguments = (None,) if arguments is None else arguments
            names.append((name, arguments))
        return "C", tuple(names)

    def _space(self) -> Names:
        """The namespace around."""
        scope = self.scope or ()
        while _path(scope) not in self.spaces:
            scope = scope[:-1]
        return scope

    def is_class(self, name: str | None) -> bool:
        """Whether a name ahead of a `::` is that of a class, and of no namespace."""
        kinds = {one.kind for one in self.named.get(name, ())}
        return "class" in kinds and "space" not in kinds
