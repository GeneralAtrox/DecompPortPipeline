"""What a template is something else for, by the arguments that its specializations have in a text, in the form of
`symbol_types`. An argument that depends on a parameter is for all that CodeWarrior GC 2.6 takes for it, which is
more than C++ says. MSVC 6.5 has no such arguments.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence

from core.open_types import (
    Arguments, _inward, _is_open, _words, bind_all, inside, is_dependent, open_arguments, open_types,
)  # fmt: skip
from core.symbol_types import Type, as_parameter, is_free_of_cv, qualified

Told = dict[tuple, object]


def _bare(one: Type) -> Type:
    return one[2] if one[0] == "Q" else one


def _matched(one: Type, given: Type) -> Type:
    """A part of an argument that depends on a parameter. Only a parameter and a pointer have qualifiers that
    count, and no array has a length that does. Of an instance that depends on none all arguments count."""
    if one is None or given is None or _is_open(one):
        return one
    one, given = _inward(one), _inward(given)
    words, one, other = _words(one if _bare(one)[0] == "P" else given), _bare(one), _bare(given)
    if isinstance(one, tuple) and one[0] == other[0]:
        if one[0] == "A":
            one = "A", other[1], _matched(one[2], other[2])
        elif one[0] in ("P", "R"):
            one = one[0], _matched(one[1], other[1])
        elif one[0] == "F" and one[2] is not None and other[2] is not None:
            one = "F", _matched(one[1], other[1]), _matched_all(one[2], other[2])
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


def open_special(some: Arguments | None, given: Arguments | None) -> int | None:
    """How much is open of whether some arguments are for those that are given, as `open_arguments` tells it. One
    parameter is one type: `Y<T, T>` is not for a `Y<int, char>`."""
    some, found = matched(some, given), defaultdict(set)
    if count := open_arguments(some, given):
        bind_all(some, given, found)
        for types in found.values():
            first, *others = types - {None} or {None}
            if any(open_types(first, one) is None and open_types(one, first) is None for one in others):
                return None
    return count


def _open_parts(one: Type) -> Iterator[Type]:
    if one is None or one[0] == "?" or one[0] == "N" and one[1] is None:
        yield one
    for part in inside(one):
        yield from _open_parts(part)


def is_for(some: Arguments | None, given: Arguments | None, is_own: Callable[[str], bool]) -> bool:
    """Whether some arguments surely are for those that are given, of a template whose parameters are its `own`."""
    if some is None or given is None:
        return False
    parts, found = [part for one in some for part in _open_parts(one)], defaultdict(set)
    if any(one is None or one[0] == "N" or len(one[1]) != 1 or not is_own(one[1][0][0]) for one in parts):
        return False
    bind_all(some := matched(some, given), given, found)
    is_bound = all(len(types := found.get(one[1][0][0], ())) == 1 and None not in types for one in parts)
    return is_bound and open_arguments(some, given) == len(parts)


def _tell(one: Type, at: tuple, found: Told, is_loose: bool = False) -> None:
    """What two types surely are others by if they have it at the same place and it differs. Every part of a type
    has its own place: of `X<char[4]>` that it is an `X`, that this has an array, of 4, and of `char`. A number
    and a type are not told apart by it, as either may be misread, so a number is at no place of a type. One that
    `is_loose` is in an argument that depends on a parameter: then what does not count is not told."""
    if one is None or one[0] == "N":
        if one is not None and one[1] is not None:
            found[*at, "N"] = one[1]
        return
    one = _inward(one)
    if _is_open(one):
        found.update(((*at, word), True) for word in _words(one))
        return
    kind = _bare(one)
    if not is_loose or kind[0] == "P":
        found[*at, "Q"] = one[1] if one[0] == "Q" else ""
        _tell_words(one, at, found)
    found[at] = kind if isinstance(kind, str) else kind[0]
    if kind[0] in ("P", "R"):
        _tell(kind[1], (*at, 0), found, is_loose)
    elif kind[0] == "A":
        if kind[1] is not None and not is_loose:
            found[*at, "A"] = kind[1]
        _tell(kind[2], (*at, 0), found, is_loose)
    elif kind[0] == "F":
        _tell(kind[1], (*at, 0), found, is_loose)
        if kind[2] is not None:
            found[*at, "F"] = len(kind[2])
            _tell_all(map(as_parameter, kind[2]), (*at, 1), found, is_loose)
    elif kind[0] == "C":
        found[*at, "C"] = kind[1][-1][0]
        is_loose = is_loose and is_dependent(kind)
        for depth, (_, arguments) in enumerate(kind[1][::-1]):
            _tell_all(arguments or (), (*at, depth), found, is_loose)


def _tell_words(one: Type, at: tuple, found: Told) -> None:
    """Which qualifiers a type has that an open `const T` may have at its place: an array has those of what it
    holds, and of a function or a reference none is told."""
    while one is not None and one[0] == "A":
        one = one[2]
    if one is not None and one[0] != "N" and not _is_open(one) and not is_free_of_cv(one):
        found.update(((*at, word), word in _words(one)) for word in ("const", "volatile"))


def _tell_all(arguments: Iterable[Type], at: tuple, found: Told, is_loose: bool = False) -> Told:
    for index, one in enumerate(arguments):
        _tell(one, (*at, index), found, is_loose)
    return found


class Specials:
    """The arguments for which a template is something else. A header may have as many of these as of the
    instances that are to be told from them, each of another shape. So each has a bit, and for every place it is
    kept which of them have something told there, and which have it alike: how many there are does not change
    how often is looked. None are arguments that can't be told. `sources` are where the text says each of them."""

    def __init__(self, lists: list[Arguments | None], sources: Sequence = ()) -> None:
        self.lists, self.sources = lists, sources
        self.told: defaultdict[tuple, int] = defaultdict(int)
        self.alike: defaultdict[tuple[tuple, object], int] = defaultdict(int)
        for number, some in enumerate(lists):
            found: Told = {}
            for index, one in enumerate(some or ()):
                _tell(one, (index,), found, is_dependent(one))
            for at, value in found.items():
                self.told[at] |= 1 << number
                self.alike[at, value] |= 1 << number

    def likely(self, arguments: Arguments) -> Iterator[int]:
        """The numbers of those that nothing is told of by which they differ from these."""
        found = (1 << len(self.lists)) - 1
        for at, value in _tell_all(arguments, (), {}).items():
            if found and (told := self.told.get(at)):
                found &= ~told | self.alike.get((at, value), 0)
        while found:
            yield (found & -found).bit_length() - 1
            found &= found - 1

    def are_others(self, arguments: Arguments) -> bool:
        """Whether all of them surely are not these arguments."""
        likely = (matched(self.lists[at], arguments) for at in self.likely(arguments))
        return all(  # whichever of them is misread
            open_special(one, arguments) is None and open_special(arguments, one) is None for one in likely
        )
