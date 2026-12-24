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
_WEAK = ("friend", "maybe")  # see `Declared`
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
        self._declare_tagged()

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
        if one.kind in ("open", "maybe", "parameter"):
            arguments = owner[-1][1] or () if owner else ()
            if one.kind == "parameter" and one.index is not None and one.index < len(arguments):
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

    def _declare_tagged(self) -> None:
        """What each `struct V*` declares of which no class is seen from there: one of the namespace
        around, not of the class (C++98 3.3.1/5)."""
        for name, scope, place, is_friend in self.elaborated:
            space = self._space_of(scope)
            with self._at(tuple((one, None) for one in scope), place):
                found = self._tagged(self._lookup(name), name)
            if not found or any(one is None or one[0] == "?" for one in found):
                kind = "maybe" if found else "friend" if is_friend else "class"
                self._add(name, Declared(kind, space, place))
        self.known.clear()
        self.instances = 0

    def _says(self, name: str, path: Path, is_whole: bool, has_values: bool) -> list[Declared]:
        """What is declared of a name in one scope. See `Declared` for what counts only alone."""
        found = [
            one for one in self.named.get(name, ())
            if one.scope == path and self._is_before(one.place, is_whole)
            and not (is_whole and one.kind == "parameter")
        ]  # fmt: skip
        if has_values:
            values = self.values.get(name, ())
            found += (one for one in values if one.scope == path and self._is_before(one.place, is_whole))
        return [one for one in found if one.kind not in _WEAK] or found

    def _members(self, owner: Names, name: str, is_whole: bool = False, has_values: bool = False,
                 seen: frozenset[Path] = frozenset()) -> tuple[set[Type], bool]:  # fmt: skip
        """What a name is in a scope, and whether that says it itself, or a class that it is made
        from, and no `using namespace` in it. `is_whole` says that this is a class that is asked for
        its member from outside: then the place does not matter, and it has no parameters. From
        inside, a class that depends on a parameter may be passed over, as compilers differ. With
        `has_values` it need not be a type, and what is none is open."""
        path, found, unknown = _path(owner), set(), ("?", ((name, None),))
        is_varied = any(one in self.varied and path[:at] not in self.spaces for at, one in enumerate(path, 1))
        says = self._says(name, path, is_whole, has_values)
        for one in says:
            if is_varied or one.kind == "value":  # what another instance says of it may be this one's
                found.add(unknown)
            elif one.kind in ("class", "friend", "space"):
                found.add(("C", (*owner, (name, None))))
            else:
                found.add(self._told(name, one, owner))
        if found:
            return found, any(one.kind not in _WEAK for one in says)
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
                found |= self._members(told[1], name, True, has_values, seen)[0]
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
                if one[0] == "C":
                    found |= self._members(one[1], name, False, has_values, seen)[0]
                else:
                    found.add(unknown)
        return found, False

    def _lookup(self, name: str, has_values: bool = False) -> set[Type]:
        """What a name without its scopes may be."""
        found: set[Type] = set()
        for end in range(len(self.scope), -1, -1) if self.scope is not None else ():
            here, is_own = self._members(self.scope[:end], name, has_values=has_values)
            found |= here
            if is_own and self.place is not None:
                break
        return found

    def _tagged(self, found: set[Type], name: str) -> set[Type]:
        """What of that a `struct V` may mean, which is no `typedef`."""
        return {
            one for one in found if one is None or one[0] == "?" or one[0] == "C" and one[1][-1][0] == name
        }  # fmt: skip

    def _named(self, names: Names, is_global: bool = False, is_tagged: bool = False,
               has_values: bool = False) -> set[Type]:  # fmt: skip
        """What a name with its scopes may be. Ahead of a `::` it can only be a class or a namespace."""
        found: set[Type] = set()
        for index, (name, arguments) in enumerate(names):
            may_be = has_values and index == len(names) - 1
            if index:
                owners = {one[2] if one is not None and one[0] == "Q" else one for one in found}
                found = set()
                for one in owners:
                    if one is None or one[0] == "?":
                        found.add(("?", names))
                    elif one[0] == "C":
                        is_whole = _path(one[1]) not in self.spaces
                        found |= self._members(one[1], name, is_whole, may_be)[0]
            else:
                found = self._members((), name, False, may_be)[0] if is_global else self._lookup(name, may_be)
                if is_tagged and len(names) == 1:  # `struct V` may declare it
                    found = self._tagged(found, name) or {("C", (*self._space(), (name, None)))}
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
