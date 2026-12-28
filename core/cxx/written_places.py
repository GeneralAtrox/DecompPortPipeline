"""Where the qualifiers of a type that a text of C++ writes are in the end. An array has those of what it holds
(C++98 8.3.4/1), and so MSVC 6.5 has it. CodeWarrior GC 2.6 has them at what all pointers in the array lead to:
`typedef int* A[3]; const A` holds `const int*`. In a template it does so before the arguments are known: with
`typedef T A[3]` the `const A` for an `int*` is one of `T`, an `int* const[3]`. But what is in a scope that depends on a
parameter, as `const typename L<T>::A`, is known only behind that. And the qualifiers of an array whose length
depends on one, `const T (&)[N]`, it adds once more to what that has become.

So a type that this may concern is read a second time, for its form: there ("T", type, is_told) is what a parameter
stands for, or a name that is only known with the arguments, if that `is_told`, and ("L", is_told, type) is what an
array holds whose length depends on one.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager

from core.cxx.head_tokens import Tokens, _is_name
from core.cxx.open_types import _inward, _is_partial, _words, held, innermost, parameter
from core.cxx.symbol_types import UNTOLD, Type, array, is_free_of_cv, qualified
from core.cxx.tied_types import bare
from core.cxx.written_heads import BASIC
from core.cxx.written_names import OWN, Lookup, Names, _is_dependent, _path
from core.cxx.written_scopes import Declared


def _is_doubtful(one: Type) -> bool:
    """Whether a type has an array with qualifiers and with pointers in it, or with what may be one."""
    if one is None or one[0] not in ("A", "F", "M", "P", "Q", "R"):
        return False
    found, is_worded = set(), False
    while one is not None:
        kind = one[2] if one[0] == "Q" else one
        if found or kind[0] == "A":
            found.add(kind[0])
            is_worded = is_worded or one[0] == "Q"
        if kind[0] not in ("A", "F", "M", "P", "R"):
            break
        one = kind[1] if kind[0] == "F" else kind[-1]
    return is_worded and not found.isdisjoint(("?", "M", "P"))


def settled(form: Type, is_late: bool | None = False) -> Type:
    """The type of a form. If that `is_late` it is in an array whose length depends on a parameter; None if this
    isn't told."""
    if form is None:
        return None
    form = _inward(form)
    words, kind = tuple(_words(form)), bare(form)
    if kind[0] == "T":
        _, one, is_told = kind
        if not words or one is None:
            return one
        behind = innermost(words, one)
        here = behind if bare(one)[0] == "A" else qualified(words, one, True)
        if is_late is None or not is_told:
            return here if here == behind and (is_told or not _is_doubtful(here)) else UNTOLD
        return behind if is_late else here
    if kind[0] == "L":
        return settled(kind[2], is_late or kind[1])
    if kind[0] == "A":
        return _held(kind[1], settled(kind[2], is_late))
    if kind[0] in ("M", "P", "R"):
        return qualified(words, (*kind[:-1], settled(kind[-1], is_late)), True)
    return qualified(words, ("F", settled(kind[1]), *kind[2:]), True) if kind[0] == "F" else form


def is_worded_at_end(one: Type) -> bool:
    """Whether what all pointers, arrays and functions in a type lead to has qualifiers."""
    while one is not None and (kind := bare(_inward(one)))[0] in ("A", "F", "L", "M", "P", "R", "T"):
        one = kind[1] if kind[0] in ("F", "T") else kind[-1]
    return one is not None and bool(_words(one))


def _held(length: int | None, inner: Type) -> Type:
    """An array in CodeWarrior GC 2.6. It takes one of functions or of `void` for a parameter of a template, which no
    text can write, but has it of the length 0."""
    end = held(inner)
    return array(0 if end is not None and (bare(end)[0] == "F" or bare(end) == "void") else length, inner)


class Placed(Lookup):
    """Tells where the qualifiers are, and what depends on a parameter for that."""

    def _instance(self, one: Type) -> Type:
        raise NotImplementedError

    def _length(self, tokens: Tokens) -> int | Type:
        raise NotImplementedError

    def _qualified(self, words: tuple[str, ...], inner: Type, named: Tokens) -> Type:
        """The type with more qualifiers. MSVC drops those of a function and of a reference (C++98 8.3.2/1).
        CodeWarrior keeps those of a function, and those of a reference if what is `named` is one only for the
        arguments of a template around, as in `typedef X<const T> P;`. An open type is one of which this isn't
        told."""
        if words and inner is not None and bare(inner)[0] == "A" and not self.is_msvc:
            return innermost(words, inner, self.is_form)
        if not words or not is_free_of_cv(inner):
            return qualified(words, inner)
        if self.is_msvc:
            return inner
        is_kept = (inner[2] if inner[0] == "Q" else inner)[0] == "F" or self._is_for_arguments(named)
        return ("?", ((None, None),)) if is_kept is None else qualified(words, inner, is_kept)

    @contextmanager
    def _as_form(self, is_form: bool) -> Iterator[None]:
        """Reads forms, or types again for what is in a form but has none itself."""
        before, self.is_form = self.is_form, is_form
        try:
            yield
        finally:
            self.is_form = before

    def _placed(self, made: Type, base: Tokens, tail: Tokens, is_taken: bool = False) -> Type:
        """What was `made` of a type and a declarator, with the qualifiers where they are. An array that `is_taken`
        by a function is none, whatever its length is."""
        if self.is_msvc or self.is_form or not _is_doubtful(made):
            return made
        with self._as_form(True):
            form = self.declared(self._base(base)[0], tail, named=base)
        if is_taken and form is not None and bare(form)[0] == "A":
            _, length, inner = _inward(form)
            form = "A", length, inner[2] if inner is not None and inner[0] == "L" else inner
        return settled(form)

    def _late(self, names: Names, is_global: bool, tokens: Tokens) -> Type:
        """What a name stands for in a form if it is in a scope that depends on a parameter; None for any other."""
        if len(names) < 2 or (is_so := self._is_for_arguments(tokens, True)) is False:
            return None
        with self._as_form(False):
            found = self._named(names, is_global)
            return "T", self._instance(found.pop()) if len(found) == 1 else ("?", names), is_so is True

    def _array(self, tokens: Tokens, inner: Type) -> Type:
        """An array of the length that tokens write."""
        with self._as_form(False):
            length = self._length(tokens)
        if self.is_form and not self.is_given and (is_late := self._is_late(tokens, length)) is not False:
            inner = "L", is_late, inner
        return array(length, inner) if self.is_msvc else _held(length, inner)

    def _is_late(self, tokens: Tokens, length: int | Type) -> bool | None:
        """Whether the length of an array depends on a parameter; None if that can't be told."""
        if parameter(length):
            return True
        if not any(map(_is_name, tokens)):
            return False
        if len(tokens) == 1 and {one[0] for one in self._named(((tokens[0], None),), has_values=True)} == {"T"}:
            return True
        with self._without_arguments():
            if isinstance(self.number(tokens), int):
                return False
            is_varied = any(self._is_varied(self.scope[:end]) for end in range(1, len(self.scope) + 1))
        return True if isinstance(length, int) and not is_varied else None

    def _without_arguments(self) -> AbstractContextManager[None]:
        """Reads what stands here as if no parameter around had an argument."""
        around = tuple((name, None) for name, _ in self.scope or ())
        return self._at(around, self.place, {name: self.marks.get(name) for name in self.own})

    def _is_for_arguments(self, tokens: Tokens, is_owner: bool = False) -> bool | None:
        """Whether what tokens name depends on a parameter of a template around, whatever its argument is; None if
        that can't be told. If it `is_owner` this is asked of the scope that the last name is in."""
        if not self.own and not any(arguments for _, arguments in self.scope or ()):
            return False
        with self._without_arguments():
            return self._depends(tokens, is_owner)

    def _depends(self, tokens: Tokens, is_owner: bool = False) -> bool | None:
        """The same where no parameter around has an argument. `U` does if `typedef typename L<T>::U U;` says so,
        though any `L` has an `int&` for that."""
        start = next((at for at, one in enumerate(tokens) if one == "::" or _is_name(one)), len(tokens))
        names, is_global, _ = self._names(tokens, start)
        names = names[:-1] if is_owner else names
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
