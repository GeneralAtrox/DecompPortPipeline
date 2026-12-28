"""The types that a text of C++ writes, in the form of `symbol_types`, so that they can be compared
with those in a symbol. A name that a `typedef` declares is what that says; one that two of them
declare in different ways, or that the text does not declare at all, is an open ("?", name).

Ahead of a `::` a name can only be a class or a namespace, so there a `typedef int V` elsewhere says
nothing of it. What may be meant there `Types.owners` tells.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator
from functools import partial

from core.cxx.declarators import Head, _called, _inner_heads, _is_alone, _last_name
from core.cxx.definition_scan import _scope_of
from core.cxx.head_tokens import Tokens, _class_name, _close, _cut, _outside, _read
from core.cxx.open_types import bind_all, open_lists, parameter
from core.cxx.special_types import is_for, matched, open_special
from core.cxx.symbol_scopes import Path
from core.cxx.symbol_types import Signature, Type, as_parameter, taken, without_member_cv
from core.cxx.written_heads import (
    CV, base_end, head_key, listed_places, lists_ahead, own_name, parameters, split,
)  # fmt: skip
from core.cxx.written_names import _MOST, Names, _path
from core.cxx.written_parts import Parts
from core.cxx.written_scopes import Place, Varied

# A name ahead of a `::`, the arguments of its template, and whether it is known to be this one.
Owner = tuple[str | None, tuple | None, bool]
_ANY: tuple[Owner, ...] = ((None, None, False),)  # any scopes


class Types(Parts):
    """The types that a text declares, and reads."""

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
            tokens, is_template = _read(head)
            scope = _scope_of(tokens, is_template)
            if scope is None or scope.is_c:
                continue
            tokens = _cut(tokens, ":")
            if not scope.is_class or None in scope.names or not (last := _class_name(tokens)):
                found += ((name, None, scope.is_class) for name in scope.names)
                continue
            with self._at(tuple(one[:2] for one in found), own=_listed_names(head)):
                names, is_global, _ = self._names(tokens, last.start)
                if len(names) > 1:  # `struct N::V {`
                    told = self._named(names, is_global)
                    one = told.pop() if len(told) == 1 else ("?", ())
                    if one is None or one[0] != "C":  # nor is it known which namespace that is in
                        found = [(None, None, False)]
                        continue
                    names, path = one[1], tuple(name for name, _ in one[1])
                    found = [
                        (*name, path[:end] not in self.spaces) for end, name in enumerate(names[:-1], 1)
                    ]  # fmt: skip
            found.append((*names[-1], True))
        inside = self.unnamed.get(tuple(one[0] for one in found), ())
        if len(inside) == 1:  # the only one there, which a `typedef` may give a name
            found = [(name, *one[1:]) for name, one in zip(*inside, found)]
        return tuple(found)

    def signature(self, scopes: str, tokens: Tokens, name: str, is_instance: bool,
                  result: Tokens | None, head: str = "", has_body: bool = True,
                  meant: Names = ()) -> Signature | None:  # fmt: skip
        """That of the function `name` with this `head`, whose tokens are given, or None if it is not
        found there. `scopes` are the heads around it, and `result` is what a conversion gives. A friend
        is of no class. With the names that a symbol has, what the function takes is told as if it were `meant`."""
        around = self.scopes(scopes)
        with self._at(()):
            self.head = self._head_places(head, tuple(one[0] for one in around), has_body)
            try:
                lists = lists_ahead(head) if is_instance else []
                return self._signature(around, tokens, name, lists, result, _listed_names(head), meant)
            finally:
                self.head, self.marks = (), {}

    def _head_places(self, head: str, path: tuple[str | None, ...], has_body: bool) -> tuple[Place, ...]:
        """Where the function with a head first stands in each reading of the text. Of a template it is none,
        as compilers differ in from where they look up what is in it."""
        if any(path[:end] in self.templates for end in range(1, len(path) + 1)):
            return ()
        return tuple(self.heads.get((head_key(head), path, has_body), {}).values())

    def _signature(self, around: tuple[Owner, ...], tokens: Tokens, name: str, lists: list[Tokens],
                   result: Tokens | None, listed: dict[str, Type], meant: Names) -> Signature | None:  # fmt: skip
        """`lists` are those of each `template` ahead of the function, and `listed` the names in them."""
        scope = around[-1][0] if around else None
        ahead = tuple(one[:2] for one in around if not (one[2] and "friend" in tokens))
        with self._at(ahead, own=listed):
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
                if len(names) == 1 and inside is not None:  # what a friend takes is looked up in its class
                    inside = tuple(one[:2] for one in around)
                own = listed
                if meant and inside is not None and self._is_another(inside, listed, meant):
                    return None
                if meant and inside is not None:
                    inside, own = self._as_meant(inside, listed, _own_places(names, lists, head[start:]), meant)
                self.marks = self._marks_of(owners)
                with self._at(inside, own=own):
                    takes, cv = None if taken is None else self.parameters(taken), _cv(behind)
                    is_instance = self._is_instance(names, owners, lists, head[start:], takes, cv)
                    return Signature(names, takes, cv, is_instance, result and self.type(result), owners)
            if (taken := self._of_typedef(tokens, name)) is not None:
                return Signature(((name, None),), taken, owners=self.owners(ahead, (), False), is_typed=True)
        return None

    def _as_meant(self, inside: Names, listed: dict[str, Type], places: dict[str | None, int | None],
                  meant: Names) -> tuple[Names, dict[str, Type]]:  # fmt: skip
        """The scopes around a function with the arguments that these have in a symbol's names, and what each of
        the parameters that are `listed` ahead of it stands for if it is that function: the argument at its own
        place in its own template, whatever others there are. `places` are those of its own list, of which MSVC 6.5
        says nothing. What isn't told stays open, as does a parameter that a member of a class around may hide."""
        found: defaultdict[str | None, set[Type]] = defaultdict(set)
        scopes = [*inside]
        for at, (one, other) in enumerate(zip(inside[::-1], meant[-2::-1]), 1):
            path, (name, written), (_, given) = _path(inside[: len(inside) - at + 1]), one, other
            if name != other[0]:
                break
            if given is None or written is None and path not in self.templates:
                continue
            told: defaultdict[str | None, set[Type]] = defaultdict(set)
            bind_all(matched(written, given), given, told, self.is_msvc)
            for one, types in told.items():
                if self._is_listed(listed, path, one):
                    found[one] |= types
            if written is None or open_special(written, given, self.is_msvc) is not None:
                scopes[-at] = name, given
        given = meant[-1][1]
        for one, at in places.items():
            is_told = given is not None and at is not None and len(places) == len(given)
            found[one] = {given[at] if is_told else None}
        classes = [tuple(scopes[:end]) for end in range(1, len(scopes) + 1)]
        classes = [one for one in classes if _path(one) not in self.spaces]
        own = dict(listed)
        for name, types in found.items():
            is_hidden = len(types) > 1 or any(self._members(one, name, True)[0] for one in classes)
            if name in listed or not is_hidden:
                own[name] = None if is_hidden else next(iter(types))
        return tuple(scopes), own

    def _marks_of(self, owners: frozenset[tuple[Owner, ...]]) -> dict[str, Type]:
        """Which parameter of a class each name ahead of a function is, as in `int J<A, B>::f`: that of `J` in the
        same place, by the name that it has there."""
        found: dict[str, Type] = {}
        for owner in owners if len(owners) == 1 else ():
            for end, (_, arguments, _) in enumerate(owner, 1):
                path = tuple(one[0] for one in owner[:end])
                for order in self.orders.get(path, ()):
                    told = zip(map(parameter, arguments or ()), order)
                    found |= {one[0][0][0]: ("?", ((name, None),), path) for one, name in told if one and not one[1]}
        return found

    def _is_another(self, inside: Names, listed: dict[str, Type], meant: Names) -> bool:
        """Whether a class around a function surely is not the one that a symbol has, as the text has something else
        for the same arguments that is for fewer: of `Box<int*>` nothing is a member of `Box<T>` if there is a
        `Box<T*>`. If two may be meant of which none is for fewer, this isn't told."""
        for end, (one, other) in enumerate(zip(inside[::-1], meant[-2::-1])):
            name, written = one
            if name != other[0]:
                break
            path, given = _path(inside[: len(inside) - end]), other[1]
            if name not in self.varied or path not in self.templates or given is None:
                continue
            is_own, fits = partial(self._is_listed, listed, path), partial(is_for, is_msvc=self.is_msvc)
            specials = self._specials(name)
            likely = ((*specials.sources[at], specials.lists[at]) for at in specials.likely(given))
            readings = {
                one[0] for one, place, some in likely
                if fits(some, given, one[3].__contains__) and self._varied_path(one, place) == path and (
                    written is None or fits(written, some, is_own) and not fits(some, written, one[3].__contains__)
                )
            }  # fmt: skip
            if path in self.mains and self.mains[path].keys() <= readings:
                return True
        return False

    def _is_listed(self, listed: dict[str, Type], path: Path, name: str | None) -> bool:
        """Whether a name is that of a parameter ahead of a function, or ahead of a class that it stands in."""
        return name in listed or bool(self.listed.of(name, path))

    def _varied_path(self, one: Varied, place: Place) -> Path | None:
        """The template that is something else for some arguments, with its scopes."""
        _, scope, given, own = one
        with self._at(tuple((around, None) for around in scope), place, dict.fromkeys(own)):
            names, is_global, _ = self._names([*given], 0)
            found = self._named((*names[:-1], (names[-1][0], None)), is_global)
        paths = {_path(told[1]) if told[0] == "C" else None for told in found}
        return paths.pop() if len(paths) == 1 else None

    def _is_instance(self, names: Names, owners: frozenset[tuple[Owner, ...]], lists: list[Tokens],
                     written: Tokens, takes: tuple[Type, ...] | None, cv: frozenset[str]) -> bool | None:  # fmt: skip
        """Whether a function is an instance of a template itself, or a template, and not only the member of one.
        `lists` are those ahead of it, and `written` is its name. `template<> int X<int>::f()` is a mere member,
        but not if there is an `X<int>` for itself, whose `f` is a template: then it is not told. If `f` is one in
        `X`, CodeWarrior takes that for an instance of it, unless `X` has another `f` that takes the same."""
        if names[-1][1] is not None or not lists or len(names) == 1:
            return names[-1][1] is not None or bool(lists)
        if lists[-1]:  # the parameters are those of the class if that has them for its arguments
            return bool(_own_places(names, lists, written))
        owner, *others = owners
        if others or len(lists) > sum(arguments is not None for _, arguments, _ in owner):
            return None if others else True
        inside, name = tuple(one[:2] for one in owner), names[-1][0]
        if self._is_varied(inside) or {*self.members.get((None, name), {}).values()} - {False}:
            return None
        path, mains = _path(inside), self.mains.get(_path(inside), {})
        found = {  # those that no other `X` for some arguments has
            head: is_maker for (head, at), is_maker in self.members.get((path, name), {}).items()
            if at[0] not in mains or self._is_in_main(at, path)
        }  # fmt: skip
        if not {*found.values()} - {False}:
            return False
        plain = [head for head, is_maker in found.items() if not is_maker]
        if None in found.values() or len(plain) > _MOST:
            return None
        counts = {one for head in plain for one in self._open_members(inside, name, head, takes, cv)} - {None}
        return False if 0 in counts else None if counts else True

    def _open_members(self, inside: Names, name: str, head: str, takes: tuple[Type, ...] | None,
                      cv: frozenset[str]) -> set[int | None]:  # fmt: skip
        """How much is open of whether each member of a name that a statement declares takes the same; None if it
        does not. One statement may declare several, as `int f(char* a), f(int a);` does, or one by a type."""
        found: set[int | None] = set()
        tokens = _read(head)[0]
        base = tokens[: base_end(tokens)]
        with self._at(inside):
            for one in split(tokens[len(base) :]):
                one = [*base, *_cut(one, ":", "=")]
                heads = (one for one in self._heads(one, inside[-1][0]) if _last_name(one[0])[0][-1] == name)
                if told := next(heads, None):
                    own, own_cv = None if told[1] is None else self.parameters(told[1]), _cv(told[2])
                elif own_name(one[len(base) :]) == name:
                    if (own := self._of_typedef(one, name)) is None:  # what its type is can't be told
                        found.add(1)
                        continue
                    own_cv = frozenset()
                else:
                    continue
                found.add(open_lists(own, takes, self.is_msvc) if own_cv == cv else None)
        return found or {1}

    def _of_typedef(self, tokens: Tokens, name: str) -> tuple[Type, ...] | None:
        """What the function `name` takes if a type alone declares it, as `extern "C" F f;` does: all that is
        written in the type, and of that what `parameters` tells of a function."""
        base, at = self._base(tokens) if "typedef" not in tokens else (None, 0)
        base = base[2] if base is not None and base[0] == "Q" else base
        for one in split(tokens[at:]) if base is not None and base[0] == "F" else ():
            while one[:1] == ["("] and one[-1:] == [")"]:
                one = one[1:-1]
            if one == [name]:
                return base[2] if self.is_msvc else (*(without_member_cv(as_parameter(one)) for one in taken(base)),)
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
            if not found or behind[:1] in (["("], ["["]):  # what stands ahead is only the type
                yield from _inner_heads(inside, _called(behind))
                continue
            name, others = found[0][-1], []
            if len(_cut(inside, ",")) == len(inside):  # else they are parameters
                others = list(_inner_heads(inside, None))
            is_type = name in self.own or any(one.kind != "space" for one in self.named.all(name))
            is_type = _is_alone(ahead, found) and (is_type or any(True for _ in self.listed.all(name)))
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
        return all(one and one[0] == "C" and tuple(a for a, _ in one[1]) in self.spaces for one in found)


def _listed_names(head: str) -> dict[str, Type]:
    """The parameters of the templates ahead of a head, of which it isn't told what they stand for."""
    return dict.fromkeys(name for name, _ in parameters(head)) if "template" in head else {}


def _own_places(names: Names, lists: list[Tokens], written: Tokens) -> dict[str | None, int | None]:
    """The places of the parameters that a function has itself, if it is a template. The last list ahead of a
    member is that of its class if this has them for its arguments."""
    places = listed_places(lists[-1]) if lists and lists[-1] else {}
    return places if len(names) == 1 or places.keys().isdisjoint(written) else {}


def _cv(behind: Tokens) -> frozenset[str]:
    """The qualifiers behind what a function takes."""
    return frozenset(CV).intersection(behind[:2])
