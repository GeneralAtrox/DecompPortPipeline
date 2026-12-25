"""How a text of C++ writes one type: what is ahead of a declarator, what that makes of it, the arguments of a
template and what a function takes. The names in it are looked up as `written_names` does.
"""
from __future__ import annotations

from core.declarators import _parameter_name, _to_member
from core.head_tokens import _SPECIFIERS, _TAGS, Angles, Tokens, _close, _cut, _is_name, doubtful
from core.open_types import _is_partial
from core.symbol_scopes import Path
from core.symbol_types import MEMBER, Type, array, as_parameter, is_free_of_cv, qualified
from core.written_heads import BASIC, CV, SKIPPED, basic, split
from core.written_names import VALUE, Lookup, Names, _are_values, _is_dependent, _path, one_of, size
from core.written_numbers import KEEPS, keeps
from core.written_scopes import Declared

# Ahead of a name that is looked up in the class of an object first, or that can only be that of a type or of a
# template there, whatever hides it elsewhere: how `Angles` reads that needs no more to be known.
_OTHERWISE = _TAGS | frozenset(". -> template operator typename new".split())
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
        with self._at(around, self.place, dict.fromkeys(self.own)):
            return self._depends(tokens)

    def _depends(self, tokens: Tokens) -> bool | None:
        """The same where no parameter around has an argument. `U` does if `typedef typename L<T>::U U;` says so,
        though any `L` has an `int&` for that."""
        start = next((at for at, one in enumerate(tokens) if one == "::" or _is_name(one)), len(tokens))
        names, is_global, _ = self._names(tokens, start)
        if not names or not BASIC.isdisjoint(tokens[:start]):
            return False
        around, (*owner, (name, arguments)) = _path(self.scope or ()), names
        if not owner and not is_global and arguments is None:
            if name in self.own:
                return True
            found = (self._depends_in(self.scope[:end], name) for end in range(len(around), 0, -1))
            return next((is_so for is_said, is_so in found if is_said), False)
        if any(self._is_varied(self.scope[:end]) for end in range(1, len(around) + 1)):
            return None
        if any(map(_is_partial, self._named(names, is_global))):
            return True
        if arguments is not None or not owner:
            return _is_partial(arguments) or (None if _is_dependent(names) else False)
        found = self._named(tuple(owner), is_global)
        scope = next(iter(found))[1] if len(found) == 1 and next(iter(found))[0] == "C" else ()
        if not scope:
            return None
        if _path(scope) != around[: len(scope)]:  # else it is the class around
            if any(_is_partial(one) for _, one in (*owner, *scope)) or self._is_of_template(scope):
                return True
            if _is_dependent((*owner, *scope)):
                return None
        bare = tuple((one, None if _is_dependent(((one, given),)) else given) for one, given in scope)
        return self._depends_in(bare, name, True)[1]

    def _is_of_template(self, owner: Names) -> bool:
        """Whether a scope is an instance that a class template has inside, of which nothing is told: what that
        has depends on this one's arguments, whatever its own are."""
        ends = [at for at, (_, arguments) in enumerate(owner, 1) if arguments is not None]
        return bool(ends) and any(
            owner[at - 1][1] is None and _path(owner[:at]) in self.templates for at in range(1, ends[-1])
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
                if one.kind == "other" and (self.declared("int", [*one.tail]) or "?")[0] == "R":
                    self.dependent[key] = False  # it is a reference itself, whatever that is one to
                elif one.kind in ("other", "using"):
                    with self._at(owner, one.place):
                        self.dependent[key] = self._depends([*one.base])
                elif one.kind in ("class", "space"):
                    self.dependent[key] = False
            found.add(self.dependent[key])
        return found.pop() if len(found) == 1 else None if found else False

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
