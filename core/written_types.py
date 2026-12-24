"""The types that a text of C++ writes, in the form of `symbol_types`, so that they can be compared
with those in a symbol. A name that a `typedef` declares is what that says; one that two of them
declare in different ways, or that the text does not declare at all, is an open ("?", name).

Ahead of a `::` a name can only be a class or a namespace, so there a `typedef int V` elsewhere says
nothing of it. What may be meant there `Types.owners` tells.
"""
from __future__ import annotations

import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager

from core.definition_scan import (
    _SPECIFIERS, _TAGS, _is_ahead_of_name, _is_alone, _is_name, _last_name, _scope_of, _to_member,
)  # fmt: skip
from core.head_tokens import Tokens, _close, _cut, _outside, _read_clear
from core.symbol_scopes import Path
from core.symbol_types import MEMBER, Signature, Type, array, as_parameter, qualified
from core.written_scopes import BASIC, CV, SKIPPED, Declarations, Declared, Place, basic, number, split

# A name ahead of a `::`, the arguments of its template, and whether it is known to be this one.
Owner = tuple[str | None, tuple | None, bool]
Names = tuple[tuple[str | None, tuple | None], ...]
# That of a function up to its name, what it takes, or None if this is in doubt, and what is behind.
Head = tuple[Tokens, Tokens | None, Tokens]
_ANY: tuple[Owner, ...] = ((None, None, False),)  # any scopes
_MOST = 64  # of the scopes that one name may stand for, and of the names that lead to one


class Types(Declarations):
    """The types that a text declares, and reads. A name is looked up from `scope`, where it stands,
    outwards. Of what stands at no known `place`, such as the head of a function, it is not known
    what was declared ahead of it, so there each scope around may be meant."""

    def __init__(self, codes: Iterable[str]) -> None:
        """`codes` are the readings of the text, without comments, its literals empty."""
        super().__init__(codes)
        self.known: dict[Declared, Type] = {}
        self.lock, self.depth = threading.RLock(), 0
        self.scope: Names | None = ()  # None if it can't be told
        self.place: Place | None = None

    @contextmanager
    def _at(self, scope: Names | None, place: Place | None = None) -> Iterator[None]:
        with self.lock:
            before = self.scope, self.place
            self.scope, self.place = scope, place
            try:
                yield
            finally:
                self.scope, self.place = before

    # --- names --------------------------------------------------------------------------------

    def _told(self, name: str, one: Declared) -> Type:
        """What a declaration says of a name. One that leads to itself, or too far, tells nothing."""
        if one.kind == "open":
            return "?", ((name, None),)
        if one.kind != "other":
            return "C", (*((scope, None) for scope in one.scope), (name, None))
        if one not in self.known:
            self.known[one] = "?", ((name, None),)
            self.depth += 1
            if self.depth <= _MOST:
                with self._at(tuple((scope, None) for scope in one.scope), one.place):
                    self.known[one] = self.declared(self._base(list(one.base))[0], list(one.tail))
            self.depth -= 1
        return self.known[one]

    def _is_before(self, place: Place) -> bool:
        return self.place is None or place[0] == self.place[0] and place < self.place

    def _members(self, owner: Names, name: str, seen: frozenset[Path] = frozenset()) -> tuple[set[Type], bool]:
        """What a name is in a scope, and whether that says it itself, or a class that it is made
        from, and no `using namespace` in it."""
        path, found = tuple(one for one, _ in owner), set()
        for one in self.named.get(name, ()):
            if one.scope == path and self._is_before(one.place):
                is_own = one.kind in ("class", "space")
                found.add(("C", (*owner, (name, None))) if is_own else self._told(name, one))
        if found or path in seen:
            return found, bool(found)
        seen |= {path}
        for scope, place, base in self.bases.get(path, ()):
            with self._at(tuple((one, None) for one in scope), place):
                told = self._base(list(base))[0]
            is_known = told is not None and told[0] == "C"
            found |= self._members(told[1], name, seen)[0] if is_known else {("?", ((name, None),))}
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
                found |= self._members(one[1], name, seen)[0] if one[0] == "C" else {("?", ((name, None),))}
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
                        found |= self._members(one[1], name)[0]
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

    def _space(self) -> Names:
        """The namespace around."""
        scope = self.scope or ()
        while tuple(one for one, _ in scope) not in self.spaces:
            scope = scope[:-1]
        return scope

    def is_class(self, name: str | None) -> bool:
        """Whether a name ahead of a `::` is that of a class, and of no namespace."""
        kinds = {one.kind for one in self.named.get(name, ())}
        return "class" in kinds and "space" not in kinds

    def owners(self, around: Names, names: Names, is_global: bool) -> frozenset[tuple[Owner, ...]]:
        """What stands around a function whose head says `names` ahead of its own, in the scopes
        `around` it. Of one that can't be told, no name is known to be the scope's own."""
        around = () if is_global else around
        if not names:
            return frozenset({tuple((*one, one[0] is not None) for one in around)})
        if names[0][0] is None:
            return frozenset({_ANY})
        with self._at(around):
            found = {one[2] if one[0] == "Q" else one for one in self._named(names, is_global)}
        return frozenset(
            tuple((*name, True) for name in one[1]) if one is not None and one[0] == "C"
            else tuple((*name, False) for name in (*around, *names))
            for one in found
        )  # fmt: skip

    def scopes(self, text: str) -> tuple[tuple[str | None, tuple | None, bool], ...]:
        """The names in the heads around a function, as in `namespace N { struct X<int>`, and of each
        whether it is that of a class. None is a class without a name."""
        found: list[tuple[str | None, tuple | None, bool]] = []
        for head in filter(str.strip, text.split("{")):
            tokens, is_template = _read_clear(head)
            scope = _scope_of(tokens, is_template)
            if scope is None or scope.is_c:
                continue
            tokens = _cut(tokens, ":")
            while tokens[-1] in ("final", "sealed", "abstract"):
                tokens = tokens[:-1]
            if not scope.is_class or None in scope.names or not (last := _last_name(tokens)):
                found += ((name, None, scope.is_class) for name in scope.names)
                continue
            with self._at(tuple(one[:2] for one in found)):
                names, is_global, _ = self._names(tokens, last[1])
                if len(names) > 1:  # `struct N::V {`
                    told = self._named(names, is_global)
                    one = told.pop() if len(told) == 1 else ("?", ())
                    names = one[1] if one[0] == "C" else ((None, None),)
                    found = [(*name, False) for name in names[:-1]]
            found.append((*names[-1], True))
        return tuple(found)

    # --- types --------------------------------------------------------------------------------

    def _base(self, tokens: Tokens) -> tuple[Type, int]:
        """The type ahead of a declarator, and where that begins, as `base_end` tells it."""
        words, qualifiers, base, at, is_tagged = [], [], None, 0, False
        while at < len(tokens):
            token = tokens[at]
            if token in CV:
                qualifiers.append(token)
            elif token in _TAGS:
                is_tagged = True
            elif token in BASIC and not base:
                words.append(token)
            elif (_is_name(token) or token == "::") and not base and not words:
                names, is_global, at = self._names(tokens, at)
                if names:
                    found = self._named(names, is_global, is_tagged)
                    base = found.pop() if len(found) == 1 else ("?", names)
                continue
            elif token not in SKIPPED and token != "::":
                break
            at += 1
        if words:
            base = basic(words)
            if (word := next((one for one in words if one in self.late), None)):
                base = "?", ((word, None),)  # a `bool` from before there was one
        return qualified(tuple(qualifiers), base), at

    def _names(self, tokens: Tokens, at: int) -> tuple[Names, bool, int]:
        """The name with its scopes at a place, whether a `::` is ahead of it, and what stands
        behind it. A `template` may stand behind each `::`."""
        found, is_global = [], tokens[at : at + 1] == ["::"]
        while tokens[at : at + 1] in (["::"], ["template"]):
            at += 1
        while at < len(tokens) and _is_name(tokens[at]):
            name, arguments, at = tokens[at], None, at + 1
            if tokens[at : at + 1] == ["<"] and (end := _close(tokens, at)):
                arguments, at = self.arguments(tokens[at + 1 : end]), end + 1
            found.append((name, arguments))
            if tokens[at : at + 1] != ["::"] or tokens[at + 1 : at + 2] == ["*"]:
                break
            at += 1 + (tokens[at + 1 : at + 2] == ["template"])
        return tuple(found), is_global, at

    def arguments(self, tokens: Tokens) -> tuple[Type, ...]:
        """Those of a template."""
        return tuple(
            self.type(one) if (value := number(one)) is None else ("N", value)
            for one in split(tokens) if one
        )  # fmt: skip

    def type(self, tokens: Tokens) -> Type:
        base, at = self._base(tokens)
        return self.declared(base, tokens[at:])

    def declared(self, base: Type, tokens: Tokens) -> Type:
        """What a declarator makes of the type ahead of it; None if this can't be read."""
        at = 0
        while base is not None and at < len(tokens):
            if (member := _to_member(tokens, at)) is not None:
                base, at = MEMBER, member
            elif tokens[at] in ("*", "&"):
                base = "P" if tokens[at] == "*" else "R", base
            elif tokens[at] in CV:
                base = qualified((tokens[at],), base)
            elif tokens[at] not in _SPECIFIERS:
                break
            at += 1
        rest, inner = tokens[at:], None
        if rest and _is_name(rest[0]):
            rest = rest[1:]
        elif rest[:1] == ["("] and (end := _close(rest, 0)):
            inside = rest[1:end]
            is_declarator = inside and (inside[0] in ("*", "&", "(") or inside[0] in _SPECIFIERS - {*CV})
            if is_declarator or _to_member(inside, 0) is not None:
                rest, inner = rest[end + 1 :], inside
            elif len(inside) == 1 and _is_name(inside[0]):  # `(h)`: a name or a type
                return None
        behind: list[tuple] = []
        while rest:
            end = _close(rest, 0) if rest[0] in ("(", "[") else None
            if end is None:
                return None
            length = number(rest[1:end])
            behind.append(("A", length) if rest[0] == "[" else ("F", self.parameters(rest[1:end])))
            rest = rest[end + 1 :]
        for kind, told in reversed(behind):
            base = array(told, base) if kind == "A" else ("F", base, told)
        return base if inner is None else self.declared(base, inner)

    def parameters(self, tokens: Tokens) -> tuple[Type, ...]:
        """Those between the parentheses of a function."""
        found = []
        while tokens[-3:] == [".", ".", "."]:
            tokens, found = tokens[:-3], ["..."]
        tokens = tokens[:-1] if tokens[-1:] == [","] else tokens
        ahead = [as_parameter(self.type(_cut(one, "="))) for one in split(tokens)] if tokens else []
        return (*(() if ahead == ["void"] else ahead), *found)

    def signature(self, scopes: str, tokens: Tokens, name: str, is_instance: bool,
                  result: Tokens | None) -> Signature | None:  # fmt: skip
        """That of the function `name` with this head, or None if it is not found there. `scopes`
        are the heads around it, and `result` is what a conversion gives. A friend is of no class."""
        around = self.scopes(scopes)
        scope = around[-1][0] if around else None
        ahead = tuple(one[:2] for one in around if not (one[2] and "friend" in tokens))
        with self._at(ahead):
            for head, taken, behind in self._heads(_cut(tokens, ":", "="), scope):
                path, start = _last_name(head)
                if path[-1] != name:
                    continue
                names, is_global, _ = self._names(head, start)
                if path[0] is None:  # `X<1<2>::f`
                    names = (None, None), (name, None)
                elif name[0] == "~":
                    names = *names, (name, None)
                if not names:
                    continue
                owners = self.owners(ahead, names[:-1], is_global)
                inside = next(iter(owners)) if len(owners) == 1 else _ANY
                inside = tuple(one[:2] for one in inside) if all(one[2] for one in inside) else None
                with self._at(inside):
                    return Signature(
                        names, None if taken is None else self.parameters(taken),
                        "const" in behind[:2], is_instance or names[-1][1] is not None,
                        result and self.type(result), owners,
                    )  # fmt: skip
            if (taken := self._of_typedef(tokens, name)) is not None:
                return Signature(((name, None),), taken, owners=self.owners(ahead, (), False), is_typed=True)
        return None

    def _of_typedef(self, tokens: Tokens, name: str) -> tuple[Type, ...] | None:
        """What the function `name` takes if a type alone declares it, as `extern "C" F f;` does."""
        base, at = self._base(tokens) if "typedef" not in tokens else (None, 0)
        base = base[2] if base is not None and base[0] == "Q" else base
        for one in split(tokens[at:]) if base is not None and base[0] == "F" else ():
            while one[:1] == ["("] and one[-1:] == [")"]:
                one = one[1:-1]
            if one == [name]:
                return base[2]
        return None

    def _heads(self, tokens: Tokens, scope: str | None) -> Iterator[Head]:
        """The functions that a head may be that of, the likelier first. `T (f(int a))` is an `f` that
        gives `T`, or a `T` that takes such a function: of an `f` that is in doubt the parameters are
        left open. `scope` is the class around, whose constructor has its name. What a constructor
        takes has no scopes, so of `T (V::f(int a))` there is no doubt."""
        for at in (at for at in _outside(tokens) if tokens[at] == "("):
            ahead, end = tokens[:at], _close(tokens, at)
            if end is None or ahead[-1:] == [")"]:  # the parameters of `(V::f)`, or of what `f` gives
                continue
            inside, behind = tokens[at + 1 : end], tokens[end + 1 :]
            found = _last_name(ahead)
            if not found or behind[:1] == ["("]:  # what stands ahead is only the type
                yield from _inner_heads(inside, _called(behind))
                continue
            name, others = found[0][-1], []
            if len(_cut(inside, ",")) == len(inside):  # else they are parameters
                others = list(_inner_heads(inside, None))
            is_type = _is_alone(ahead, found) and any(one.kind != "space" for one in self.named.get(name, ()))
            is_maker = name == (found[0][-2] if len(found[0]) > 1 else scope)
            is_maker = is_maker and not self._is_space(ahead, found[1])
            is_sure = [is_type and (not is_maker or len(_last_name(one[0])[0]) > 1) for one in others]
            yield from (one for one, is_one in zip(others, is_sure) if is_one)
            yield ahead, inside, behind
            yield from ((one[0], None, one[2]) for one, is_one in zip(others, is_sure) if not is_one)

    def _is_space(self, tokens: Tokens, at: int) -> bool:
        """Whether what is ahead of the last name of the one at a place is a namespace."""
        names, is_global, _ = self._names(tokens, at)
        found = self._named(names[:-1], is_global) if len(names) > 1 else {None}
        return all(one and one[0] == "C" and tuple(name for name, _ in one[1]) in self.spaces for one in found)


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
