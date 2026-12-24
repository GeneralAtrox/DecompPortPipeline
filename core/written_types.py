"""The types that a text of C++ writes, in the form of `symbol_types`, so that they can be compared
with those in a symbol. A name that a `typedef` declares is what that says; one that two of them
declare in different ways, or that the text does not declare at all, is an open ("?", name).

Ahead of a `::` a name can only be a class or a namespace, so there a `typedef int V` elsewhere says
nothing of it. What may be meant there `Types.owners` tells.
"""
from __future__ import annotations

from collections.abc import Iterator

from core.declarators import (
    Head, _called, _inner_heads, _is_alone, _last_name, _parameter_name, _to_member,
)  # fmt: skip
from core.definition_scan import _scope_of
from core.head_tokens import (
    _SPECIFIERS, _TAGS, Angles, Tokens, _class_name, _close, _cut, _is_name, _outside, _read, doubtful,
)  # fmt: skip
from core.open_types import open_lists
from core.symbol_types import MEMBER, Signature, Type, array, as_parameter, qualified
from core.written_heads import BASIC, CV, SKIPPED, basic, head_key, listed_names, lists_ahead, parameters, split
from core.written_names import _MOST, VALUE, Lookup, Names, _are_values, _path, one_of, size
from core.written_numbers import KEEPS, keeps
from core.written_scopes import Place

# A name ahead of a `::`, the arguments of its template, and whether it is known to be this one.
Owner = tuple[str | None, tuple | None, bool]
_ANY: tuple[Owner, ...] = ((None, None, False),)  # any scopes
# Ahead of a name that is looked up in the class of an object first, or that can only be that of a type or of a
# template there, whatever hides it elsewhere: how `Angles` reads that needs no more to be known.
_OTHERWISE = _TAGS | frozenset(". -> template operator typename new".split())
_LARGEST = 256  # of the parts of the arguments of a template: a type may double in each of many steps


class Types(Lookup):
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
                    base = self._instance(found.pop()) if len(found) == 1 else ("?", names)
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
                takes = self._taken((*found, (name, None)), is_global)
                arguments, at = self.arguments(*takes, tokens[at + 1 : end]), end + 1
            found.append((name, arguments))
            if tokens[at : at + 1] != ["::"] or tokens[at + 1 : at + 2] == ["*"]:
                break
            at += 1 + (tokens[at + 1 : at + 2] == ["template"])
        return tuple(found), is_global, at

    def arguments(self, takes: set[tuple[str, ...]], is_known: bool, tokens: Tokens) -> tuple[Type, ...]:
        """Those of a template that takes one of these, for sure if that `is_known`. If they are too large,
        each may be any. A number may be another if the type of its parameter may change it: a `bool`
        makes 1 of 2."""
        found = []
        if len(tokens) == 1 and (inside := doubtful(tokens[0])) and (tokens := self._told_apart(inside)) is None:
            return (None,)
        for at, one in enumerate(filter(None, split(tokens))):
            kinds = {kinds[at] if at < len(kinds) else "" for kinds in takes}
            is_type = kinds in ({"type"}, {"template"})
            if is_type or (value := self.number(one)) is None:
                is_value = bool(kinds) and kinds <= KEEPS.keys()
                told = self._argument(one, is_type, is_value, VALUE if is_known else None)
            else:
                told = "N", value
            is_other = told is not None and told[0] == "N" and not keeps(kinds, told[1])
            found.append(VALUE if is_other else told)
        return tuple(found) if size(tuple(found)) <= _LARGEST else (None,) * len(found)

    def _told_apart(self, tokens: Tokens) -> Tokens | None:
        """Arguments that can be read in several ways, as the names ahead of each `<` in them say it, or None if
        that is not enough. Of a parameter that a function has ahead nothing is said: MSVC 6.5 takes a name for
        that, and CodeWarrior for what is around the function."""
        known: dict[int, bool] = {}
        for at in (at for at, token in enumerate(tokens) if token == "<" and at and _is_name(tokens[at - 1])):
            if tokens[max(at - 2, 0)] == "template":  # `A::template B<`, whatever another `B` is
                known[at] = True
                continue
            if (start := _start_from_here(tokens, at - 1)) is None:
                continue
            names, is_global, _ = self._names(tokens[start:at], 0)
            if len(names) == 1 and not is_global and names[0][0] in self.taken:
                continue
            told = {self._is_template(one) for one in self._named(names, is_global, has_values=True)}
            if len(told) == 1 and None not in told:  # else one of them may be a template, and another none
                known[at] = told.pop()
        told = Angles(tokens, given=True, known=known).reading()
        return None if told and any(map(doubtful, told[:1])) else told

    def _argument(self, tokens: Tokens, is_type: bool, is_value: bool, value: Type) -> Type:
        """One that is written without a number: a type, or a value that has a name or is reckoned. Then
        it is open, but for a parameter of the template around that stands for a number. If it is not
        known what the template takes, a name may still be hidden by that of a value, and then what
        begins with it is no type either. `value` is what one is of which no more is told."""
        names, is_global, end = self._names(tokens, 0) if not is_type else ((), False, 0)
        if names:
            found = self._named(names, is_global, has_values=True)
            if end == len(tokens):
                told = self._instance(one_of(found, names))
                return told if not is_value or told is not None and told[0] == "N" else value
            sign, *behind = tokens[end : end + 2]
            if sign in ("*", "&") and behind and _is_name(behind[0]) and behind[0][0] != "_":
                return value if is_value else VALUE  # `K*J` declares nothing here, so it is a product
            if not is_value and found != self._named(names, is_global):
                return VALUE if _are_values(found) else None
        return value if is_value else self.type(tokens, is_alone=True)

    def type(self, tokens: Tokens, is_alone: bool = False) -> Type:
        """That which tokens write. One that `is_alone` declares nothing."""
        base, at = self._base(tokens)
        return self.declared(base, tokens[at:], is_alone)

    def declared(self, base: Type, tokens: Tokens, is_alone: bool = False) -> Type:
        """What a declarator makes of the type ahead of it; None if this can't be read, or if it has a
        name though it `is_alone`."""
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
            if is_alone:
                return None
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
            length = self.number(rest[1:end])
            behind.append(("A", length) if rest[0] == "[" else ("F", self.parameters(rest[1:end])))
            rest = rest[end + 1 :]
        for kind, told in reversed(behind):
            base = array(told, base) if kind == "A" else ("F", base, told)
        return base if inner is None else self.declared(base, inner, is_alone)

    def parameters(self, tokens: Tokens) -> tuple[Type, ...]:
        """Those between the parentheses of a function. The name of each is `taken` for those behind it, and for
        what these take themselves."""
        found, ahead, names = [], [], []
        while tokens[-3:] == [".", ".", "."]:
            tokens, found = tokens[:-3], ["..."]
        tokens = tokens[:-1] if tokens[-1:] == [","] else tokens
        for one in (_cut(one, "=") for one in split(tokens)) if tokens else ():
            base, at = self._base(one)
            ahead.append(as_parameter(self.declared(base, one[at:])))
            if (name := _parameter_name(one[at:])) and name not in self.taken:
                self.taken.add(name)
                names.append(name)
        self.taken.difference_update(names)
        return (*(() if ahead == ["void"] else ahead), *found)

    def signature(self, scopes: str, tokens: Tokens, name: str, is_instance: bool,
                  result: Tokens | None, head: str = "", has_body: bool = True) -> Signature | None:  # fmt: skip
        """That of the function `name` with this `head`, whose tokens are given, or None if it is not
        found there. `scopes` are the heads around it, and `result` is what a conversion gives. A friend
        is of no class."""
        around = self.scopes(scopes)
        with self._at(()):
            self.head = self._head_places(head, tuple(one[0] for one in around), has_body)
            try:
                lists = lists_ahead(head) if is_instance else []
                return self._signature(around, tokens, name, lists, result, _listed_names(head))
            finally:
                self.head = ()

    def _head_places(self, head: str, path: tuple[str | None, ...], has_body: bool) -> tuple[Place, ...]:
        """Where the function with a head first stands in each reading of the text. Of a template it is none,
        as compilers differ in from where they look up what is in it."""
        if any(path[:end] in self.templates for end in range(1, len(path) + 1)):
            return ()
        return tuple(self.heads.get((head_key(head), path, has_body), {}).values())

    def _signature(self, around: tuple[Owner, ...], tokens: Tokens, name: str, lists: list[Tokens],
                   result: Tokens | None, listed: set[str]) -> Signature | None:  # fmt: skip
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
                with self._at(inside, own=listed):
                    takes, is_const = None if taken is None else self.parameters(taken), "const" in behind[:2]
                    is_instance = self._is_instance(names, owners, lists, head[start:], takes, is_const)
                    return Signature(names, takes, is_const, is_instance, result and self.type(result), owners)
            if (taken := self._of_typedef(tokens, name)) is not None:
                return Signature(((name, None),), taken, owners=self.owners(ahead, (), False), is_typed=True)
        return None

    def _is_instance(self, names: Names, owners: frozenset[tuple[Owner, ...]], lists: list[Tokens],
                     written: Tokens, takes: tuple[Type, ...] | None, is_const: bool) -> bool | None:  # fmt: skip
        """Whether a function is an instance of a template itself, or a template, and not only the member of one.
        `lists` are those ahead of it, and `written` is its name. `template<> int X<int>::f()` is a mere member,
        but not if there is an `X<int>` for itself, whose `f` is a template: then it is not told. If `f` is one in
        `X`, CodeWarrior takes that for an instance of it, unless `X` has another `f` that takes the same."""
        if names[-1][1] is not None or not lists or len(names) == 1:
            return names[-1][1] is not None or bool(lists)
        if lists[-1]:  # the parameters are those of the class if that has them for its arguments
            return listed_names(lists[-1]).isdisjoint(written)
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
        counts = {self._open_member(inside, name, head, takes, is_const) for head in plain} - {None}
        return False if 0 in counts else None if counts else True

    def _open_member(self, inside: Names, name: str, head: str, takes: tuple[Type, ...] | None,
                     is_const: bool) -> int | None:  # fmt: skip
        """How much is open of whether a member with this head takes the same; None if it does not."""
        with self._at(inside):
            for ahead, taken, behind in self._heads(_cut(_read(head)[0], ":", "="), inside[-1][0]):
                if _last_name(ahead)[0][-1] == name:
                    own = None if taken is None else self.parameters(taken)
                    return open_lists(own, takes) if ("const" in behind[:2]) == is_const else None
        return 1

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


def _listed_names(head: str) -> set[str]:
    return {name for name, _ in parameters(head)} if "template" in head else set()


def _start_from_here(tokens: Tokens, at: int) -> int | None:
    """Where the name at a place begins, with its scopes, if it is looked up from where it stands, or from
    around all if a `::` is ahead of it. That of a member is not, as in `g.h`, `p->A::h` and `g.~K`, nor one in a
    scope that is no mere name, as in `X<1>::h` and `decltype(v)::h`."""
    while at > 1 and tokens[at - 1] == "::" and _is_name(tokens[at - 2]):
        at -= 2
    if at and tokens[at - 1] == "::":
        at -= 1
        if at and tokens[at - 1] in (">", ")", "]"):
            return None
    before = at - 1
    while before >= 0 and tokens[before] in CV:  # `g.operator const T<1>*()`
        before -= 1
    if before > 0 and tokens[before] == "~" and tokens[before - 1] in (".", "->", "::"):
        return None
    return None if before >= 0 and tokens[before] in _OTHERWISE else at
