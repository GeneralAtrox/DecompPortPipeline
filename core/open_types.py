"""How much is left open of whether two types are the same, in the form of `symbol_types`: that of a symbol
and one that a text writes (`overloads`), or two that a text gives to a template (`written_names`).
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Iterator

from core.symbol_types import MEMBER, Type, as_parameter, is_free_of_cv, qualified

Arguments = tuple[Type, ...]


def _is_open(one: Type) -> bool:
    return one[0] == "?" or one[0] == "Q" and one[2][0] == "?"


def _inward(one: Type) -> Type:
    """An array with its qualifiers at what it holds (C++98 8.3.4/1), where an open `T` may have them too."""
    if one[0] == "Q" and one[2][0] == "A":
        return "A", one[2][1], qualified(tuple(one[1].split()), one[2][2], True)
    return one


def _words(one: Type) -> set[str]:
    return set(one[1].split()) if one is not None and one[0] == "Q" else set()


def _lacks(one: Type, other: Type) -> bool:
    """Whether an open type has a qualifier that another one has not, so that this is no `const T`. Those of an
    array are at what it holds. Of a function and a reference some are dropped, so of these nothing is told."""
    while other is not None and other[0] == "A":
        other = other[2]
    if not (words := _words(one)) or other is None or _is_open(other) or other[0] == "N" or is_free_of_cv(other):
        return False
    return not words <= _words(other)


def open_types(written: Type, meant: Type) -> int | None:
    """How much is left open of whether two types are the same; None if they are not. Two that a text
    leaves open are never known to be the same, though it calls them so: a `Num` may be another
    elsewhere, and the `T` of a template is what each instance has."""
    if written is None or meant is None:
        return 1
    written, meant = _inward(written), _inward(meant)
    if _is_open(written) or _is_open(meant):
        return None if _lacks(written, meant) or _lacks(meant, written) else 1
    if (written[0] == "N") != (meant[0] == "N"):  # what the text has as a type may be a number, misread
        return None if written[0] == "N" else 1
    if isinstance(written, str) or isinstance(meant, str) or written[0] != meant[0]:
        return 0 if written == meant else None
    if written == MEMBER:  # of which class, and which type it has, is not read
        return 1
    if written[0] == "C":
        return _open_names(written[1], meant[1])
    if written[0] == "F":
        return total([open_types(written[1], meant[1]), open_lists(written[2], meant[2])])
    if written[0] == "N" and None in (written[1], meant[1]):
        return 1
    if written[0] == "A" and (written[1] == meant[1] or None in (written[1], meant[1])):
        return total([int(None in (written[1], meant[1])), open_types(written[2], meant[2])])
    if written[1] != meant[1] and written[0] in ("A", "N", "Q"):
        return None
    return 0 if written[0] == "N" else open_types(written[-1], meant[-1])


def bind(written: Type, given: Type, found: defaultdict[str, set[Type]]) -> None:
    """What each open name in a type stands for if that is the one that is given; None if this isn't told."""
    if not isinstance(written, tuple):
        return
    if _is_open(written):
        names = written[-1][1] if written[0] == "Q" else written[1]
        if len(names) == 1 and names[0][1] is None:
            words = _words(written)
            if given is None or not words <= _words(given):
                given = None
            elif words:
                given = qualified(tuple(_words(given) - words), given[2])
            found[names[0][0]].add(given)
        return
    written, given = _inward(written), _inward(given) if given is not None else None
    if given is None or written[0] != given[0]:
        return
    if written[0] == "C":
        for (_, some), (_, others) in zip(written[1][::-1], given[1][::-1]):
            bind_all(some, others, found)
    elif written[0] == "F":
        bind(written[1], given[1], found)
        bind_all(written[2], given[2], found)
    elif written[0] in ("A", "P", "Q", "R"):
        bind(written[-1], given[-1], found)


def bind_all(written: Arguments | None, given: Arguments | None, found: defaultdict[str, set[Type]]) -> None:
    for one, other in zip(written or (), given or ()):
        bind(one, other, found)


def total(counts: list[int | None]) -> int | None:
    return None if None in counts else sum(counts)


def open_lists(written: tuple[Type, ...] | None, meant: tuple[Type, ...] | None) -> int | None:
    if written is None or meant is None:
        return 1
    if len(written) != len(meant):
        return None
    return total([open_types(as_parameter(a), as_parameter(b)) for a, b in zip(written, meant)])


def _open_names(written: tuple, meant: tuple) -> int | None:
    """Of two classes. The scopes may be left out, or go by another name; a default argument of a
    template is only in the symbol. None is a scope that can't be told."""
    if written[-1][0] != meant[-1][0]:
        return None
    names = [one[0] for one in written]
    is_other = None in names or names != [one[0] for one in meant]
    return total([int(is_other), *(open_arguments(a[1], b[1]) for a, b in zip(written[::-1], meant[::-1]))])


def open_arguments(written: tuple[Type, ...] | None, meant: tuple[Type, ...] | None) -> int | None:
    if written is None or meant is None:
        return int(written != meant)
    return total([int(len(written) != len(meant)), *map(open_types, written, meant)])


def _are_others(one: Arguments, other: Arguments) -> bool:
    """Whether the arguments of a template surely are not these others, whichever of them is misread."""
    return open_arguments(one, other) is None and open_arguments(other, one) is None


def _is_partial(one: Type) -> bool:
    return isinstance(one, tuple) and (one[:1] == ("?",) or any(map(_is_partial, one)))


def _of_any_length(one: Type) -> Type:
    """What CodeWarrior GC 2.6 takes for the arguments `T[4]` of a partial specialization: an `int[5]` too."""
    if not isinstance(one, tuple):
        return one
    parts = tuple(map(_of_any_length, one))
    return ("A", None, parts[2]) if len(one) == 3 and one[0] == "A" and _is_partial(one[2]) else parts


def _tell(one: Type, at: tuple, found: dict[tuple, object]) -> None:
    """What two types surely are others by if they have it at the same place and it differs. Every part of a type
    has its own place: of `X<char[4]>` that it is an `X`, that this has an array, of 4, and of `char`. A number
    and a type are not told apart by it, as either may be misread, so a number is at no place of a type."""
    if one is None or _is_open(one):
        return
    if one[0] == "N":
        if one[1] is not None:
            found[*at, "N"] = one[1]
        return
    one = _inward(one)
    words, one = (one[1], one[2]) if one[0] == "Q" else ("", one)
    if one[0] != "C":
        found[at] = words, one if isinstance(one, str) else one[0]
    elif one[1][-1][0] is not None:
        found[at] = words, "C", one[1][-1][0]
        for depth, (_, arguments) in enumerate(one[1][::-1]):
            _tell_all(arguments or (), (*at, depth), found)
    if one[0] in ("P", "R"):
        _tell(one[1], (*at, 0), found)
    elif one[0] == "A":
        if one[1] is not None:
            found[*at, "A"] = one[1]
        _tell(one[2], (*at, 0), found)
    elif one[0] == "F":
        _tell(one[1], (*at, 0), found)
        if one[2] is not None:
            found[*at, "F"] = len(one[2])
            _tell_all(map(as_parameter, one[2]), (*at, 1), found)


def _tell_all(arguments: Iterable[Type], at: tuple, found: dict[tuple, object]) -> dict[tuple, object]:
    for index, one in enumerate(arguments):
        _tell(one, (*at, index), found)
    return found


class Specials:
    """The arguments for which a template is something else. A header may have as many of these as of the
    instances that are to be told from them, so they are found by all that is told of both, wherever it is in
    them. `shapes` are the places at which something is told, with the arguments of which it is told there."""

    def __init__(self, lists: list[Arguments | None]) -> None:
        self.is_told = None not in lists
        self.shapes: defaultdict[tuple, list[tuple[dict[tuple, object], Arguments]]] = defaultdict(list)
        self.shared: dict[tuple[tuple, tuple], defaultdict[tuple, list[Arguments]]] = {}
        for one in lists:
            if one is not None:
                told = _tell_all(one := _of_any_length(one), (), {})
                self.shapes[tuple(told)].append((told, one))

    def _likely(self, arguments: Arguments) -> Iterator[Arguments]:
        """Those that nothing is told of by which they differ from these."""
        own = _tell_all(arguments, (), {})
        for shape, alike in self.shapes.items():
            places = tuple(at for at in shape if at in own)
            if (found := self.shared.get((shape, places))) is None:
                found = self.shared[shape, places] = defaultdict(list)
                for told, one in alike:
                    found[tuple(told[at] for at in places)].append(one)
            yield from found.get(tuple(own[at] for at in places), ())

    def are_others(self, arguments: Arguments) -> bool:
        """Whether all of them surely are not these arguments."""
        return self.is_told and all(_are_others(one, arguments) for one in self._likely(arguments))
