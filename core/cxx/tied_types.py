"""Whether two lists of types can be the same where both may have parameters of templates. Each parameter is one type
wherever it stands: `Y<T, T>` is for no `Y<int, char>`, whichever of the two is the specialization and which is asked
for, and `Y<T, T>` may be a `Y<U, U>`, but no `Y<U*, int>`.

The first list is that of a specialization, whose parameters CodeWarrior GC 2.6 takes from the arguments as they stand.
The second one is what is asked for: its parameters are any types, of which a qualifier may be lost on the way.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from itertools import zip_longest

from core.cxx.open_types import (
    Arguments, _inward, _words, inside, is_dependent, is_kept_for, open_led_to, open_types, parameter, without_words,
    words_of,
)  # fmt: skip
from core.cxx.symbol_types import Type, as_parameter, function, qualified, taken, unchained

CV = "const", "volatile"
GIVEN, ASKED = 0, 1  # of which list a type is
# How a type tells what a parameter is: as it stands, but for `loosened`, also but for its own qualifiers, or also but
# for those of `unchained`. LED_TO is but for what `open_led_to` does not mind. AS_WRITTEN stands beside LOOSE while an
# argument of a specialization that depends on a parameter is compared: in its pointers to members all counts. IN_ARRAY
# is but for the qualifiers that CodeWarrior GC 2.6 takes for those of the array around, see `open_types.words_of`.
STRICT, LOOSE, BARE, UNCHAINED, LED_TO, AS_WRITTEN, IN_ARRAY = 0, 1, 3, 7, 8, 16, 32
_MOST = 16  # of what is told of one parameter: beyond that nothing more is
Both = tuple[int, int]  # the lists that two types are of
Loose = tuple[int, int]  # for each of them, how the other one tells what its parameters are
Own = tuple[int, tuple]  # a parameter, by its list and what `parameter` tells of it
Term = tuple[Type, int, int]  # what one stands for, the list that this is of, and how it tells that


def bare(one: Type) -> Type:
    return one[2] if one[0] == "Q" else one


def loosened(one: Type, other: Type) -> Type:
    """An argument that depends on a parameter, without all that CodeWarrior GC 2.6 does not mind in it: lengths of
    arrays, and qualifiers but for those of a parameter and a pointer: any other type has all of them, as it may be
    a `const T`. Of an instance without a parameter all counts, but only if the `other` type, that it is to be
    the same as, has none there either: a `Y<char, int>` is loose where that is a `Y<T, int>`."""
    if one is None:
        return None
    one, other = _inward(one), other and _inward(other)
    words, kind, what = tuple(_words(one)), bare(one), other and bare(other)
    if kind[0] == "?":
        return one
    if isinstance(kind, str):
        return qualified(CV, kind)
    what = what if what and what[0] == kind[0] else kind  # else they are not the same, or it is not told
    if kind[0] in ("M", "P", "R"):
        return qualified(words, (kind[0], *_loosened_all(kind[1:], what[1:])))
    if kind[0] == "A":
        return "A", None, loosened(kind[2], what[2])
    if kind[0] == "F":
        lists = _loosened_all(kind[2], what[2]), _loosened_all(taken(kind), taken(what))
        return function(loosened(kind[1], what[1]), *lists)
    if kind[0] == "C" and (is_dependent(kind) or is_dependent(what)):
        pairs = zip_longest(kind[1][::-1], what[1][::-1][: len(kind[1])], fillvalue=(None, None))
        kind = "C", tuple((name, _loosened_all(some, others)) for (name, some), (_, others) in pairs)[::-1]
    return qualified(CV, kind) if kind[0] == "C" else kind


def _loosened_all(some: Arguments | None, others: Arguments | None) -> Arguments | None:
    others = (others or ())[: len(some or ())]
    return some and (*map(loosened, some, others), *(loosened(one, one) for one in some[len(others) :]))


def _parts(one: Type) -> Iterator[tuple]:
    """The parameters that a type has inside. It is none of them itself."""
    for part in inside(bare(one)) if one is not None else ():
        if part is not None:
            own = parameter(bare(part))
            yield from _parts(part) if own is None else (own,)


class _Ties:
    """What each parameter stands for as far as it is told, and which of them are the same."""

    def __init__(self, is_msvc: bool) -> None:
        self.is_msvc = is_msvc
        self.same: dict[Own, Own] = {}
        self.terms: dict[Own, dict[Term, None]] = {}

    def _first(self, own: Own) -> Own:
        while own in self.same:
            own = self.same[own]
        return own

    def _is(self, own: Own, term: Term) -> bool:
        """That a parameter stands for this too; False if it can't."""
        known = self.terms.setdefault(self._first(own), {})
        if term in known or len(known) == _MOST:
            return True
        before = [*known]
        known[term] = None
        return all(self._are_one(term, one) for one in before)

    def _are_one(self, term: Term, other: Term) -> bool:
        (one, of_one, how), (two, of_two, how_other) = term, other
        how |= how_other
        some, others = (loosened(one, two), loosened(two, one)) if how & LOOSE else (one, two)
        if how & BARE == BARE:
            is_bare = how & UNCHAINED != UNCHAINED
            one, two, some, others = map(self._without_own_cv if is_bare else unchained, (one, two, some, others))
        if how & IN_ARRAY:
            one, two, some, others = (without_words(kind, CV, False, True) for kind in (one, two, some, others))
        if are_others(some, others, self.is_msvc, bool(how & LED_TO)):
            return False
        return self.fit(one, two, (of_one, of_two), (how & ~AS_WRITTEN,) * 2)

    def _without_own_cv(self, one: Type) -> Type:
        return without_words(one, CV, self.is_msvc)

    def _join(self, own: Own, other: Own) -> bool:
        own, other = self._first(own), self._first(other)
        if own == other:
            return True
        self.same[own] = other
        return all(self._is(other, term) for term in self.terms.pop(own, {}))

    def fit(self, one: Type, two: Type, both: Both, loose: Loose) -> bool:
        """What two types tell of the parameters in them if they are the same; False if then one of these can't be
        anything. In what else they differ `open_types` tells."""
        if one is None or two is None:
            return True
        own, other = parameter(bare(one)), parameter(bare(two))
        if own and other:
            return self._fit_open((both[0], own), one, (both[1], other), two, loose)
        if own:
            return self._stands_for((both[0], own), one, two, both[1], loose[0])
        if other:
            return self._stands_for((both[1], other), two, one, both[0], loose[1])
        one, two = bare(_inward(one)), bare(_inward(two))
        if isinstance(one, str) or one[0] != two[0]:
            return True
        if one[0] != "A":  # only of an array the qualifiers are those of what is in it
            loose = tuple(how if how & UNCHAINED == UNCHAINED else how & ~BARE | how & LOOSE for how in loose)
        elif not self.is_msvc:
            loose = tuple(how & ~BARE | how & LOOSE | IN_ARRAY if how & UNCHAINED == BARE else how for how in loose)
        if one[0] in ("C", "F"):
            loose = tuple(how & (LOOSE | AS_WRITTEN) for how in loose)
        if one[0] == "C":
            if both == (GIVEN, ASKED) and not is_dependent(one):
                loose = loose[0], STRICT
            elif both == (ASKED, GIVEN) and not is_dependent(two):
                loose = STRICT, loose[1]
            lists = zip(one[1][::-1], two[1][::-1])
            return all(self.fit_all(some or (), others or (), both, loose) for (_, some), (_, others) in lists)
        if one[0] == "F":
            return self.fit(one[1], two[1], both, loose) and self._fit_taken(taken(one), taken(two), both, loose)
        if one[0] == "A":
            return self._fit_length(one[1], two[1], both, loose) and self.fit(one[2], two[2], both, loose)
        if one[0] == "M":
            is_led_to = not self.is_msvc and not (loose[0] | loose[1]) & AS_WRITTEN
            inside = tuple(how | LED_TO for how in loose) if is_led_to else loose
            owners = tuple(how & (LOOSE | AS_WRITTEN) for how in loose)
            return self.fit(one[1], two[1], both, owners) and self.fit(one[2], two[2], both, inside)
        return self.fit(one[1], two[1], both, loose) if one[0] in ("P", "R") else True

    def fit_all(self, some: Iterable[Type], others: Iterable[Type], both: Both, loose: Loose) -> bool:
        return all(self.fit(one, two, both, loose) for one, two in zip(some, others))

    def _fit_open(self, own: Own, one: Type, other: Own, two: Type, loose: Loose) -> bool:
        """The same of two parameters. If both have a qualifier either may have that of the other one too."""
        kinds = {bare(one)[0], bare(two)[0]}
        is_changed = any(side == ASKED and _is_changed(bare(some)) for (side, _), some in ((own, one), (other, two)))
        if len(kinds) > 1 or is_changed or _words(one) and _words(two):
            return True
        in_array = (loose[0] | loose[1]) & IN_ARRAY
        if _words(two) or (loose[0] & LED_TO or in_array) and not _words(one):
            return self._is(own, (two, other[0], loose[0] | in_array))
        return self._is(other, (one, own[0], loose[1])) if _words(one) else self._join(own, other)

    def _stands_for(self, own: Own, written: Type, told: Type, side: int, how: int) -> bool:
        """The same of a parameter that is `written`, with its qualifiers, where the other type is `told`."""
        words = _words(written)
        if (bare(written)[0] == "N") != (bare(told)[0] == "N") or own[0] == ASKED and _is_changed(bare(written)):
            return True  # one of them is misread, or the number is another one
        if words and own[0] == ASKED:  # it may have them itself too
            how |= BARE
        elif words and not words <= words_of(told, self.is_msvc):
            return True
        elif words:
            told = without_words(told, words, self.is_msvc)
        return self._is(own, (told, side, how))

    def _fit_taken(self, some: Arguments | None, others: Arguments | None, both: Both, loose: Loose) -> bool:
        """The same of what two functions take. What is asked for may lose a qualifier there, or be an array. Of a
        pointer to a member that is asked for no qualifiers count, unless the other function depends on a parameter."""
        most = STRICT if self.is_msvc else UNCHAINED
        for written in zip(some or (), others or ()):
            pair = tuple(map(as_parameter, written))
            is_kept = pair != written and any(is_kept_for(one, self.is_msvc) for one in written)
            is_lost = any(
                (is_kept or side == ASKED) and one is not None and parameter(bare(one)) for side, one in zip(both, pair)
            )  # fmt: skip
            hows = loose
            if None not in pair and pair[0][0] == pair[1][0] == "M":
                hows = tuple(how or (STRICT, most)[side == ASKED] for side, how in zip(both, loose))
            if not is_lost and not self.fit(*pair, both, hows):
                return False
        return True

    def _fit_length(self, one: Type | int, two: Type | int, both: Both, loose: Loose) -> bool:
        """The same of the lengths of two arrays."""
        one, two = (("N", at) if isinstance(at, int) else at for at in (one, two))
        is_minded = not (parameter(one) and loose[0] & LOOSE or parameter(two) and loose[1] & LOOSE)
        return not is_minded or self.fit(one, two, both, loose)

    def is_endless(self) -> bool:
        """Whether some parameter would be a part of itself, as no type is."""
        parts = {
            own: {self._first((side, part)) for one, side, _ in terms for part in _parts(one)}
            for own, terms in self.terms.items()
        }  # fmt: skip
        while ends := [own for own, some in parts.items() if parts.keys().isdisjoint(some)]:
            for own in ends:
                del parts[own]
        return bool(parts)


def _is_changed(one: Type) -> bool:
    """Whether a number may be another one than the parameter that is written for it."""
    return one[0] == "N" and not one[4]


def are_others(one: Type, two: Type, is_msvc: bool, is_led_to: bool = False) -> bool:
    """Whether two types surely are not the same, whichever of them is misread. Either may be what a pointer to a
    member leads to."""
    if is_led_to:
        return open_led_to(one, two) is None and open_led_to(two, one) is None
    return open_types(one, two, is_msvc) is None and open_types(two, one, is_msvc) is None


def are_torn(some: Arguments, given: Arguments, is_msvc: bool) -> bool:
    """Whether the arguments of a specialization can't be those that are given, as some parameter in either would
    have to be two types."""
    ties = _Ties(is_msvc)
    hows = (STRICT, LOOSE | AS_WRITTEN), (STRICT, STRICT)
    pairs = [(one, two, hows[not is_dependent(one)]) for one, two in zip(some, given)]
    return not all(ties.fit(one, two, (GIVEN, ASKED), loose) for one, two, loose in pairs) or ties.is_endless()
