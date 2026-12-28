"""What a template is something else for, by the arguments that its specializations have in a text, in the form of
`symbol_types`. An argument that depends on a parameter is for all that CodeWarrior GC 2.6 takes for it, which is
more than C++ says. MSVC 6.5 has no such arguments.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from itertools import combinations

from core.cxx.open_types import (
    Arguments, _inward, _is_open, _words, bind_all, held, innermost, inside, is_dependent, is_kept_for, length,
    open_arguments, parameter, told_words, without_words, words_of,
)  # fmt: skip
from core.cxx.symbol_types import Type, as_parameter, function, qualified, taken
from core.cxx.tied_types import are_others, are_torn, bare

Told = dict[tuple, object]
_MOST = 16  # of the places of a parameter that are compared, and of what is looked at one by one
_QUALIFIED = {"Q", "const", "volatile"}  # behind the place of a type, what tells its qualifiers
_ASIDE = {"T", "="}  # what is no part of a type, but tells which one it is


def _matched(one: Type, given: Type) -> Type:
    """A part of an argument that depends on a parameter. Only a parameter and a pointer have qualifiers that
    count, one to a member too, and no array has a length that does. Of an instance that depends on none all
    arguments count."""
    if one is None or given is None or _is_open(one):
        return one
    one, given = _inward(one), _inward(given)
    if one[0] == "A" and _is_open(given):  # what all pointers in it lead to has those of a `const U`
        return innermost(tuple(_words(given)), without_words(one, _QUALIFIED, False), None)
    words, one, other = _words(one if bare(one)[0] in ("M", "P") else given), bare(one), bare(given)
    if isinstance(one, tuple) and one[0] == other[0]:
        if one[0] == "A":
            one = "A", other[1], _matched(one[2], other[2])
        elif one[0] in ("M", "P", "R"):
            one = one[0], *_matched_all(one[1:], other[1:])
        elif one[0] == "F" and one[2] is not None and other[2] is not None:
            lists = _matched_all(one[2], other[2]), _matched_all(taken(one), taken(other))
            one = function(_matched(one[1], other[1]), *lists)
        elif one[0] == "C" and is_dependent(one):
            pairs = [*zip(one[1][::-1], other[1][::-1])][::-1]
            names = ((name, some and _matched_all(some, others or ())) for (name, some), (_, others) in pairs)
            one = "C", (*one[1][: -len(pairs)], *names)
    return qualified(tuple(words), one, True)


def _matched_all(some: Arguments, given: Arguments) -> Arguments:
    return *map(_matched, some, given), *some[len(given) :]


def matched(some: Arguments | None, given: Arguments | None) -> Arguments | None:
    """The arguments of a specialization with all that CodeWarrior GC 2.6 does not mind in them as it is in those
    that are given: `Y<T, const int[4]>` is for a `Y<int, int[5]>` too. It minds all in one that has no parameter."""
    if some is None or given is None:
        return some
    pairs = zip(some, given)
    return *(_matched(*pair) if is_dependent(pair[0]) else pair[0] for pair in pairs), *some[len(given) :]


def open_special(some: Arguments | None, given: Arguments | None, is_msvc: bool) -> int | None:
    """How much is open of whether some arguments are for those that are given, as `open_arguments` tells it. One
    parameter is one type: `Y<T, T>` is not for a `Y<int, char>`, nor is `Y<int, char>` for a `Y<T, T>`."""
    count = open_arguments(matched(some, given), given, is_msvc)
    return None if count and some is not None and given is not None and are_torn(some, given, is_msvc) else count


def _open_parts(one: Type) -> Iterator[Type]:
    if one is None or one[0] == "?" or one[0] == "N" and one[1] is None:
        yield one
    for part in inside(one):
        yield from _open_parts(part)


def is_for(some: Arguments | None, given: Arguments | None, is_own: Callable[[str], bool], is_msvc: bool) -> bool:
    """Whether some arguments surely are for those that are given, of a template whose parameters are its `own`."""
    if some is None or given is None:
        return False
    parts, found = [part for one in some for part in _open_parts(one)], defaultdict(set)
    if any(one is None or one[0] == "N" or len(one[1]) != 1 or not is_own(one[1][0][0]) for one in parts):
        return False
    bind_all(some := matched(some, given), given, found, is_msvc)
    is_bound = all(len(types := found.get(one[1][0][0], ())) == 1 and None not in types for one in parts)
    return is_bound and open_arguments(some, given, is_msvc) == len(parts)


def _tell(one: Type, at: tuple, found: Told, is_msvc: bool, is_loose: bool | None = None) -> None:
    """What two types surely are others by if they have it at the same place and it differs. Every part of a type
    has its own place: of `X<char[4]>` that it is an `X`, that this has an array, of 4, and of `char`. A number
    and a type are not told apart by it, as either may be misread, so a number is at no place of a type. One that
    `is_loose` is in an argument that depends on a parameter: then what does not count is not told. Of what is asked
    for that is None, and of all for MSVC 6.5: then all is told, whatever counts for the other type. Behind a `#` is
    whether it is a number, behind a `T` which parameter it is, with its qualifiers, and else the type behind a `=`."""
    if one is None:
        return
    one = _inward(one)
    kind = bare(one)
    if own := parameter(kind):
        found[*at, "T"] = own, frozenset(_words(one) if one[0] == "Q" else ())
    if _is_open(one):
        if one[0] == "Q":
            found.update(((*at, word), True) for word in _words(one))
        return
    found[*at, "#"], found[*at, "="] = one[0] == "N", one
    if one[0] == "N":
        if one[1] is not None:
            found[*at, "N"] = one[1]
        return
    if not is_loose or kind[0] in ("M", "P"):
        found[*at, "Q"] = one[1] if one[0] == "Q" else ""
        _tell_words(one, at, found, is_msvc)
    found[at] = kind if isinstance(kind, str) else kind[0]
    if kind[0] in ("M", "P", "R"):
        _tell_all(kind[:0:-1], at, found, is_msvc, is_loose)
        if kind[0] == "M" and is_loose is False:
            _untell_chain(kind, at, found, False)
    elif kind[0] == "A":
        if length(kind) is None or not is_loose:
            _tell(("N", kind[1]) if length(kind) is not None else kind[1], (*at, "A"), found, is_msvc)
        _tell(kind[2], (*at, 0), found, is_msvc, is_loose)
    elif kind[0] == "F":
        _tell(kind[1], (*at, 0), found, is_msvc, is_loose)
        if kind[2] is not None:
            found[*at, "F"] = len(kind[2])
            _tell_all(some := (*map(as_parameter, taken(kind)),), (*at, 1), found, is_msvc, is_loose)
            for index, one in enumerate(taken(kind)) if some != taken(kind) else ():
                if is_kept_for(one, is_msvc):
                    found.pop((*at, 1, index, "="))
            for index, one in enumerate(some) if is_loose is False else ():
                if one is not None and one[0] == "M":
                    _untell_chain(one, (*at, 1, index), found, True)
    elif kind[0] == "C":
        found[*at, "C"] = kind[1][-1][0]
        is_loose = is_loose and is_dependent(kind)
        for depth, (_, arguments) in enumerate(kind[1][::-1]):
            _tell_all(arguments or (), (*at, depth), found, is_msvc, is_loose)


def _untell_chain(one: Type, at: tuple, found: Told, is_taken: bool) -> None:
    """The qualifiers of the pointers that one to a member leads to do not count, see `open_types`, nor, if that
    `is_taken` by a function, those of what they lead to, see `of_codewarrior`."""
    while one is not None and bare(one)[0] in ("A", "M", "P"):
        one, at = _inward(bare(one)[-1]) if bare(one)[-1] is not None else None, (*at, 0)
        if is_taken or one is not None and bare(held(one))[0] in ("M", "P"):
            for word in _QUALIFIED:
                found.pop((*at, word), None)


def _tell_words(one: Type, at: tuple, found: Told, is_msvc: bool) -> None:
    """Which qualifiers a type has that an open `const T` may have at its place."""
    if (told := told_words(one, is_msvc)) is not None:
        found.update(((*at, word), word in told) for word in ("const", "volatile"))


def _tell_all(arguments: Iterable[Type], at: tuple, found: Told, is_msvc: bool, is_loose: bool | None = None) -> Told:
    for index, one in enumerate(arguments):
        _tell(one, (*at, index), found, is_msvc, is_loose)
    return found


def _tied(found: Told) -> dict[tuple, list[tuple[tuple, frozenset]]]:
    """The places of each parameter that has several, and its qualifiers there."""
    places: defaultdict[tuple, list[tuple[tuple, frozenset]]] = defaultdict(list)
    for at, value in found.items():
        if at[-1:] == ("T",):
            places[value[0]].append((at[:-1], value[1]))
    return {own: some for own, some in places.items() if len(some) > 1}


class Specials:
    """The arguments for which a template is something else. A header may have as many of these as of the
    instances that are to be told from them, each of another shape. So each has a bit, and for every place it is
    kept which of them have something told there, and which have it alike: how many there are does not change
    how often is looked. None are arguments that can't be told. `sources` are where the text says each of them.

    What one parameter stands for at several places is compared in the same way, for one in the specializations and
    for one in what is asked for. Else each of them would have to be looked at for each that asks."""

    def __init__(self, lists: list[Arguments | None], sources: Sequence = (), is_msvc: bool = False) -> None:
        self.lists, self.sources, self.is_msvc = lists, sources, is_msvc
        self.told: defaultdict[tuple, int] = defaultdict(int)
        self.alike: defaultdict[tuple, defaultdict[object, int]] = defaultdict(lambda: defaultdict(int))
        self.behind: defaultdict[tuple, dict[tuple, None]] = defaultdict(dict)
        # For the place of a parameter that has several, which of those of its specialization it is, and its
        # qualifiers there.
        self.tied: defaultdict[tuple, defaultdict[tuple[int, frozenset], int]]
        self.tied = defaultdict(lambda: defaultdict(int))
        self.torn: dict[tuple[tuple, tuple, bool], int] = {}
        for number, some in enumerate(lists):
            found: Told = {}
            for index, one in enumerate(some or ()):
                _tell(one, (index,), found, is_msvc, None if is_msvc else is_dependent(one))
            for which, places in enumerate(_tied(found).values()):
                for at, words in places:
                    self.tied[at][which, words] |= 1 << number
            for at, value in found.items():
                if at[-1] not in _ASIDE:
                    self.told[at] |= 1 << number
                    self.alike[at][value] |= 1 << number
        for at in self.told:
            for end in range(1, len(at) + 1):
                self.behind[at[:end]][at[end:]] = None

    def likely(self, arguments: Arguments) -> Iterator[int]:
        """The numbers of those that nothing is told of by which they differ from these."""
        found, told = (1 << len(self.lists)) - 1, _tell_all(arguments, (), {}, self.is_msvc)
        misread = [0, 0]  # as a number, and as a type: if it is but one of these, that may be so
        for at, value in told.items():
            if found and at[-1] not in _ASIDE and (known := self.told.get(at)):
                others = known & ~self.alike[at].get(value, 0)
                if at[-1] == "#":
                    misread[value] |= others
                else:
                    found &= ~others
        found &= ~(misread[0] & misread[1])
        if found:
            found &= ~self._torn_by(told)
        for places in _tied(told).values() if found else ():
            places = [one for one in places if not _is_taken(one[0], told)]
            for index, (at, words) in enumerate(places[:_MOST]):
                for other, more in places[:index]:
                    found &= ~self._torn_at(other, at, bool(words or more))
        while found:
            yield (found & -found).bit_length() - 1
            found &= found - 1

    def _torn_by(self, told: Told) -> int:
        """Those with a parameter that would have to be several of the types that are told."""
        seen: defaultdict[int, defaultdict[Type, int]] = defaultdict(lambda: defaultdict(int))
        for at, one in told.items():
            for (which, words), those in self.tied.get(at[:-1], {}).items() if at[-1] == "=" else ():
                if not words or words <= words_of(one, self.is_msvc):
                    seen[which][without_words(one, words, self.is_msvc) if words else one] |= those
        torn = 0
        for types in seen.values():
            for (one, those), (other, more) in combinations([*types.items()][:_MOST], 2):
                if those & more and are_others(one, other, self.is_msvc):
                    torn |= those & more
        return torn

    def _torn_at(self, one: tuple, other: tuple, has_words: bool) -> int:
        """Those that have surely not the same at two places, which are of one parameter of what is asked for."""
        if (key := (one, other, has_words)) not in self.torn:
            self.torn[key] = 0
            for rest in self.behind.get(one, ()):
                both = self.told[(*one, *rest)] & self.told.get((*other, *rest), 0)
                if not both or rest[-1:] == ("#",) or has_words and rest[-1:] and rest[-1] in _QUALIFIED:
                    continue
                some, others = self.alike[(*one, *rest)], self.alike[(*other, *rest)]
                for value, those in some.items():
                    both &= ~(those & others.get(value, 0))
                self.torn[key] |= both
        return self.torn[key]

    def are_others(self, arguments: Arguments) -> bool:
        """Whether all of them surely are not these arguments. If too many of them have to be looked at one by one,
        this is not told."""
        for count, at in enumerate(self.likely(arguments)):
            some = self.lists[at]
            if count == _MOST or some is None:
                return False
            fitted = matched(some, arguments)
            sides = (fitted, arguments), (arguments, fitted)  # whichever of them is misread
            is_other = all(open_arguments(*both, self.is_msvc) is None for both in sides)
            if not is_other and not are_torn(some, arguments, self.is_msvc):
                return False
        return True


def _is_taken(at: tuple, told: Told) -> bool:
    """Whether a place is that of what a function takes, where a type may lose a qualifier or be an array."""
    return at[-2:-1] == (1,) and told.get(at[:-2]) == "F"
