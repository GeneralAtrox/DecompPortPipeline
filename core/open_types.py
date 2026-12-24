"""How much is left open of whether two types are the same, in the form of `symbol_types`: that of a symbol
and one that a text writes (`overloads`), or two that a text gives to a template (`written_names`).
"""
from __future__ import annotations

from collections import defaultdict

from core.symbol_types import MEMBER, Type, as_parameter

Arguments = tuple[Type, ...]


def _is_open(one: Type) -> bool:
    return one[0] == "?" or one[0] == "Q" and one[2][0] == "?"


def open_types(written: Type, meant: Type) -> int | None:
    """How much is left open of whether two types are the same; None if they are not. Two that a text
    leaves open are never known to be the same, though it calls them so: a `Num` may be another
    elsewhere, and the `T` of a template is what each instance has."""
    if written is None or meant is None:
        return 1
    if _is_open(written) or _is_open(meant):
        return 1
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
    if written[0] == "A" and None in (written[1], meant[1]):
        return total([1, open_types(written[2], meant[2])])
    if written[1] != meant[1] and written[0] in ("A", "N", "Q"):
        return None
    return 0 if written[0] == "N" else open_types(written[-1], meant[-1])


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


def _key(one: Type) -> tuple | None:
    """What two types surely are others by, if they do not have the same; None if there is no such thing. A
    number and a type are not told apart by it, as either may be misread."""
    if one is None or _is_open(one):
        return None
    if isinstance(one, str):
        return "T", one
    if one[0] == "N":
        return None if one[1] is None else one[:2]
    if one[0] == "C":
        return None if one[1][-1][0] is None else ("C", one[1][-1][0])
    if one[0] in ("A", "F") or one == MEMBER:
        return (one[0],)
    inner = _key(one[-1])
    return None if inner is None or inner[0] == "N" else (*one[:-1], inner)


class Specials:
    """The arguments for which a template is something else. A header may have as many of these as of the
    instances that are to be told from them, so they are found by what they have at one place."""

    def __init__(self, lists: list[Arguments | None]) -> None:
        self.lists, self.is_told = [one for one in lists if one is not None], None not in lists
        self.width = max(map(len, self.lists), default=0)
        self.keyed: defaultdict[tuple[int, tuple | None], list[Arguments]] = defaultdict(list)
        self.numbers: defaultdict[tuple[int, bool], list[Arguments]] = defaultdict(list)
        for one in self.lists:
            for at in range(self.width):
                key = _key(one[at]) if at < len(one) else None
                self.keyed[at, key].append(one)
                if key is not None:
                    self.numbers[at, key[0] == "N"].append(one)

    def _like(self, at: int, key: tuple) -> list[Arguments]:
        """Those that may be the same as others with this at a place."""
        others = self.numbers.get((at, key[0] != "N"), [])
        return self.keyed.get((at, key), []) + self.keyed.get((at, None), []) + others

    def are_others(self, arguments: Arguments) -> bool:
        """Whether all of them surely are not these arguments."""
        keys = [(at, key) for at, one in enumerate(arguments[: self.width]) if (key := _key(one)) is not None]
        likely = min([self.lists, *(self._like(*one) for one in keys)], key=len)
        return self.is_told and all(_are_others(one, arguments) for one in likely)
