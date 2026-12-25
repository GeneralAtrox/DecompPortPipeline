"""How a text of C++ writes one type: what is ahead of a declarator, what that makes of it, the arguments of a
template and what a function takes. The names in it are looked up as `written_names` does.
"""
from __future__ import annotations

from core.declarators import _parameter_name, _to_member
from core.head_tokens import _SPECIFIERS, _TAGS, Angles, Tokens, _close, _cut, _is_name, doubtful
from core.open_types import _is_partial, _words, parameter
from core.symbol_scopes import Path
from core.symbol_types import (
    UNTOLD, Type, array, as_parameter, is_free_of_cv, of_codewarrior, qualified, taken, without_member_cv,
)  # fmt: skip
from core.tied_types import bare
from core.written_heads import BASIC, CV, SKIPPED, basic, split
from core.written_names import OWN, VALUE, Lookup, Names, _are_values, _is_dependent, _path, one_of, size
from core.written_numbers import KEEPS, keeps
from core.written_scopes import Declared

# Ahead of a name that is looked up in the class of an object first, or that can only be that of a type or of a
# template there, whatever hides it elsewhere: how `Angles` reads that needs no more to be known.
_OTHERWISE = _TAGS | frozenset(". -> template operator typename new".split())
_WHOLE = {"int", "wide"}  # what a parameter is that changes no number of another of these
_LARGEST = 256  # of the parts of the arguments of a template: a type may double in each of many steps


class Parts(Lookup):
    """Reads the types that a text writes."""

    def _base(self, tokens: Tokens) -> tuple[Type, int]:
        """The type ahead of a declarator, and where that begins, as `base_end` tells it."""
        words, qualifiers, base, at, is_tagged, named = [], [], None, 0, False, []
        while at < len(tokens):
            token = tokens[at]
            if token in CV:
                qualifiers.append(token)
            elif token in _TAGS:
                is_tagged = True
            elif token in BASIC and not base:
                words.append(token)
            elif (_is_name(token) or token == "::") and not base and not words:
                ahead = at
                names, is_global, at = self._names(tokens, at)
                if names:
                    named = tokens[ahead:at]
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
        return self._qualified(tuple(qualifiers), base, named), at

    def _qualified(self, words: tuple[str, ...], inner: Type, named: Tokens) -> Type:
        """The type with more qualifiers. MSVC drops those of a function and of a reference (C++98 8.3.2/1).
        CodeWarrior keeps those of a function, and those of a reference if what is `named` is one only for the
        arguments of a template around, as in `typedef X<const T> P;`. An open type is one of which this isn't
        told."""
        if not words or not is_free_of_cv(inner):
            return qualified(words, inner)
        if self.is_msvc:
            return inner
        is_kept = (inner[2] if inner[0] == "Q" else inner)[0] == "F" or self._is_for_arguments(named)
        return ("?", ((None, None),)) if is_kept is None else qualified(words, inner, is_kept)

    def _is_for_arguments(self, tokens: Tokens) -> bool | None:
        """Whether what tokens name depends on a parameter of a template around, whatever its argument is; None if
        that can't be told."""
        around = tuple((name, None) for name, _ in self.scope or ())
        if not self.own and not any(arguments for _, arguments in self.scope or ()):
            return False
        with self._at(around, self.place, {name: self.marks.get(name) for name in self.own}):
            return self._depends(tokens)

    def _depends(self, tokens: Tokens) -> bool | None:
        """The same where no parameter around has an argument. `U` does if `typedef typename L<T>::U U;` says so,
        though any `L` has an `int&` for that."""
        start = next((at for at, one in enumerate(tokens) if one == "::" or _is_name(one)), len(tokens))
        names, is_global, _ = self._names(tokens, start)
        return bool(names) and BASIC.isdisjoint(tokens[:start]) and self._depends_on(names, is_global)

    def _depends_on(self, names: Names, is_global: bool) -> bool | None:
        """The same of a name with its scopes. What is in a scope that depends on a parameter does so too. The class
        around does not, but by which names CodeWarrior GC 2.6 knows that `_instance` tells."""
        around, (*owner, (name, arguments)) = _path(self.scope or ()), names
        if not owner and not is_global and arguments is None:
            if name in self.own:
                return True
            found = (self._depends_in(self.scope[:end], name) for end in range(len(around), 0, -1))
            return next((is_so for is_said, is_so in found if is_said), False)
        if any(self._is_varied(self.scope[:end]) for end in range(1, len(around) + 1)):
            return None
        if owner and (is_so := self._depends_on(tuple(owner), is_global)) is not False:
            return is_so
        named = names if arguments is not None else tuple(owner)
        found = self._named(named, is_global) if named else set()
        scope = next(iter(found))[1] if len(found) == 1 and next(iter(found))[0] == "C" else ()
        if arguments is not None:
            if scope and self._instance(("C", scope))[1][-1][1] == OWN:
                return False
            return _is_partial(arguments) or self._is_of_template(scope) or (None if _is_dependent(names) else False)
        if not scope:
            return None if owner else False
        bare = tuple((one, None if _is_dependent(((one, given),)) else given) for one, given in scope)
        return self._depends_in(bare, name, True)[1]

    def _is_of_template(self, owner: Names) -> bool:
        """Whether a class is an instance that a class template has inside, of which nothing is told: what that
        has depends on this one's arguments, whatever its own are."""
        ends = [at for at, (_, arguments) in enumerate(owner, 1) if arguments is not None]
        return bool(ends) and any(
            owner[at - 1][1] in (None, OWN) and _path(owner[:at]) in self.templates for at in range(1, ends[-1])
        )

    def _depends_in(self, owner: Names, name: str, is_whole: bool = False) -> tuple[bool, bool | None]:
        """Whether a scope says a name, and the same of it there. What a class that the scope is made from says
        hides a parameter, but not if that class depends on one (C++98 14.6.1/7, 14.6.2/3)."""
        path, is_varied = _path(owner), self._is_varied(owner)
        if says := self._says(name, path, is_whole, False):
            return True, None if is_varied else self._is_said_for(owner, says)
        for base in self.bases.of("", path):
            if not self._is_before(base.place, is_whole):
                continue
            with self._at(owner, base.place):
                is_so = self._depends([*base.base])
            told = self._told("", base, owner)
            if is_so and not is_whole:
                continue
            if is_varied or is_so is not False or told is None or told[0] != "C":
                return True, None
            if found := self._members(told[1], name, True)[0]:
                return True, None if any(map(_is_partial, found)) else False
        return (True, owner[-1][1] is None) if not is_whole and self.listed.of(name, path) else (False, False)

    def _is_said_for(self, owner: Names, says: list[Declared]) -> bool | None:
        """The same of the name that these declare in the scope `owner`."""
        found = set()
        for one in says:
            if (key := (one, owner)) not in self.dependent:
                self.dependent[key] = None  # what leads to itself is not told
                if one.kind == "other" and (self.declared("int", [*one.tail]) or "?")[0] in ("F", "R"):
                    self.dependent[key] = False  # it is a reference or a function itself, whatever is told of that
                elif one.kind in ("other", "using"):
                    with self._at(owner, one.place):
                        self.dependent[key] = self._depends([*one.base])
                elif one.kind in ("class", "space"):
                    self.dependent[key] = False
            found.add(self.dependent[key])
        return found.pop() if len(found) == 1 else None if found else False

    def _instance(self, one: Type) -> Type:
        """The type with the arguments that a template has in the scopes around, where it is written without them:
        `X` in `X<int>` is that. If there are none, they may be any, but in a class whose own arguments are not
        told they are its `OWN`. CodeWarrior GC 2.6 takes `J<T, V>` for the class around too, if that is the
        innermost one, these are its parameters as they stand and none are written for a class around that."""
        if one is None or one[0] != "C":
            return one
        names, around, is_around = [], self.scope or (), True
        for end, (name, arguments) in enumerate(one[1], 1):
            path = _path(one[1][:end])
            if path in self.templates:
                told = around[end - 1][1] if _path(around[:end]) == path else (None,)
                if arguments is None:
                    arguments = OWN if told is None else told
                elif told is None and is_around and end == len(around) and self._are_own(path, arguments):
                    arguments = OWN
                is_around = is_around and arguments == OWN
            names.append((name, arguments))
        return "C", tuple(names)

    def _are_own(self, path: Path, arguments: tuple[Type, ...]) -> bool:
        """Whether some arguments are the parameters of a class template, as they stand."""
        told = [*map(parameter, arguments)]
        return any(told == [(((name, None),), path) for name in order] for order in self.orders.get(path, ()))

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
            if told is not None and told[0] == "N" and parameter(told):
                told = *told[:4], kinds <= _WHOLE
            elif told is not None and told[0] == "N" and not keeps(kinds, told[1]):
                told = VALUE
            found.append(told)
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
        while is_value and tokens[:1] == ["("] and _close(tokens, 0) == len(tokens) - 1:
            tokens = tokens[1:-1]
        names, is_global, end = self._names(tokens, 0) if not is_type else ((), False, 0)
        if names:
            found = self._named(names, is_global, has_values=True)
            if end == len(tokens):
                told = self._instance(one_of(found, names))
                if is_value and parameter(told):
                    return "N", None, *parameter(told), True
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
        return self.declared(base, tokens[at:], is_alone, tokens[:at])

    def declared(self, base: Type, tokens: Tokens, is_alone: bool = False, named: Tokens | None = None) -> Type:
        """What a declarator makes of the type ahead of it, that is what is `named`; None if this can't be read, or
        if it has a name though it `is_alone`."""
        at = 0
        while base is not None and at < len(tokens):
            if (member := _to_member(tokens, at)) is not None:
                base, at = self._member(tokens[at:member], base, named), member
            elif tokens[at] in ("*", "&"):
                base = "P" if tokens[at] == "*" else "R", base
            elif tokens[at] in CV:
                base = self._qualified((tokens[at],), base, [])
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
            if rest[0] in CV and behind[-1:] and behind[-1][0] == "F" and _to_member(inner or [], 0) is not None:
                behind.append(("Q", rest[0]))
                rest = rest[1:]
                continue
            end = _close(rest, 0) if rest[0] in ("(", "[") else None
            if end is None:
                return None
            is_array, inside = rest[0] == "[", rest[1:end]
            behind.append(("A", self._length(inside)) if is_array else ("F", self.parameters(inside, True)))
            rest = rest[end + 1 :]
        words = tuple(told for kind, told in behind if kind == "Q")  # those of the function that is a member
        for kind, told in reversed(behind):
            if kind == "A":
                base = array(told, base)
            elif kind == "F":
                base = qualified(words, ("F", base, told) if self.is_msvc else of_codewarrior(base, told))
        return base if inner is None else self.declared(base, inner, is_alone, None if behind or named is None else [])

    def _member(self, tokens: Tokens, inner: Type, named: Tokens | None) -> Type:
        """A pointer to a member of the class that tokens name. That of a `const` one is not told, as CodeWarrior
        GC 2.6 tells it from that of the class."""
        names, is_global, _ = self._names(tokens, 0)
        one = self._instance(one_of(self._named(names, is_global), names))
        return "M", None if one[0] == "Q" else one, inner if self.is_msvc else self.hidden(inner, named)

    def hidden(self, inner: Type, named: Tokens | None) -> Type:
        """What a pointer to a member leads to. CodeWarrior GC 2.6 has a member function take two more pointers ahead
        of all others: a `const void*`, and `this`, which has the qualifiers behind the function. Those of a `const
        Fn` stay its own. If what is `named` depends on a parameter of a template it takes none of the two, though it
        is a function. Of `Fn (S::*a)`, where nothing is named, it has them once or twice: that is not told."""
        if inner is None or (kind := bare(inner))[0] != "F":
            return inner
        if named is not None and (is_so := self._is_for_arguments(named) if named else None) is not False:
            return inner if is_so else UNTOLD
        own, words = ((), tuple(_words(inner))) if named is None else (tuple(_words(inner)), ())
        ahead = ("P", ("Q", "const", "void")), ("P", qualified(words, "void"))
        return qualified(own, of_codewarrior(kind[1], (*ahead, *taken(kind))), True)

    def _length(self, tokens: Tokens) -> int | Type:
        """That of an array, or the parameter of a template that it is."""
        told = self.number(tokens)
        if told is None and parameter(one := self._argument(tokens, False, True, None)):
            return one
        return told

    def parameters(self, tokens: Tokens, is_inside: bool = False) -> tuple[Type, ...]:
        """Those between the parentheses of a function. The name of each is `taken` for those behind it, and for
        what these take themselves. In one that `is_inside` a type CodeWarrior GC 2.6 keeps a parameter of a template
        as it is, with its qualifiers and if it is an array: then what is taken is not told."""
        found, ahead, names = [], [], []
        while tokens[-3:] == [".", ".", "."]:
            tokens, found = tokens[:-3], ["..."]
        tokens = tokens[:-1] if tokens[-1:] == [","] else tokens
        for one in (_cut(one, "=") for one in split(tokens)) if tokens else ():
            base, at = self._base(one)
            told = as_parameter(made := self.declared(base, one[at:], named=one[:at]))
            is_kept = is_inside and not self.is_msvc and made is not None and made == base
            if is_kept and (bare(base)[0] == "A" or not _words(base).issubset(one[:at])):
                told = told if self._is_for_arguments(one[:at]) is False else None
            ahead.append(told if self.is_msvc or is_inside else without_member_cv(told))
            if (name := _parameter_name(one[at:])) and name not in self.taken:
                self.taken.add(name)
                names.append(name)
        self.taken.difference_update(names)
        return (*(() if ahead == ["void"] else ahead), *found)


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
