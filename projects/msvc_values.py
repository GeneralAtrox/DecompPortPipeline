"""What a register holds, as far as its code tells: a variable's address, a number, and multiples of what
nobody knows. `arr[i * 3 - 1]` is `arr`, -4 and 12 times one unknown.
"""
from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import NamedTuple

# (what it is, the instruction or block that made it, where it was put)
Symbol = tuple[str, int, "str | int | Value"]
Terms = tuple[tuple[Symbol, int], ...]  # each symbol with its factor
START = "start"  # what a symbol is that stands for the address of a variable
_MOST_TERMS = 6


def _signed(number: int) -> int:
    return (number + 0x80000000 & 0xFFFFFFFF) - 0x80000000


@dataclass(frozen=True, slots=True)
class Value:
    """`base` is the variable whose start is counted from, or empty. A start that was subtracted is one of
    the unknowns, and becomes the base again once it is added."""

    const: int = 0
    terms: Terms = ()
    base: str = ""

    def plus(self, other: Value) -> Value | None:
        """None if the sum has no such form."""
        if self.base and other.base:
            return None
        factors = dict(self.terms)
        for symbol, factor in other.terms:
            factors[symbol] = _signed(factors.get(symbol, 0) + factor)
        base = self.base or other.base
        if base and factors.get(start := (START, 0, base)) == -1:  # how far it is from the variable's start
            base, factors[start] = "", 0
        if not base and (starts := [one for one, own in factors.items() if one[0] == START and own == 1]):
            factors[start := min(starts)] = 0
            base = start[2]
        terms = tuple(sorted(((s, f) for s, f in factors.items() if f), key=repr))
        if len(terms) > _MOST_TERMS:
            return None
        return Value(_signed(self.const + other.const), terms, base)

    def times(self, factor: int) -> Value | None:
        if self.base and factor != 1:
            return None
        terms = tuple((symbol, _signed(own * factor)) for symbol, own in self.terms if _signed(own * factor))
        found = Value(_signed(self.const * factor), terms, self.base)
        return found if self.base else Value().plus(found)

    def minus(self, other: Value) -> Value | None:
        if other.base and other.base == self.base:
            return Value(self.const, self.terms).minus(Value(other.const, other.terms))
        if other.base:
            less = self.minus(Value(other.const, other.terms))
            return less and less.plus(start_of(other.base).times(-1))
        return self.plus(other.times(-1))

    def replaced(self, symbol: Symbol, value: Value) -> Value | None:
        """With a value in the place of a symbol."""
        factor = dict(self.terms)[symbol]
        rest = Value(self.const, tuple(one for one in self.terms if one[0] != symbol), self.base)
        scaled = value.times(factor)
        return scaled and rest.plus(scaled)

    def weight(self, name: str) -> int:
        """How often the address of a variable is in it: once in an address that was made from it, and never
        in a mere distance or in what has nothing to do with it."""
        return (self.base == name) + dict(self.terms).get((START, 0, name), 0)


def unknown(symbol: Symbol) -> Value:
    return Value(0, ((symbol, 1),))


def start_of(name: str) -> Value:
    """The address of a variable as an unknown."""
    return unknown((START, 0, name))


# --- what comparisons tell of the unknown part ---------------------------------------------------


class Range(NamedTuple):
    """The least and the most, where they are known, and rows of numbers that it is none of."""

    least: int | None = None
    most: int | None = None
    barred: frozenset[tuple[int, int]] = frozenset()

    def is_none_of(self, low: int, high: int) -> bool:
        is_out = self.least is not None and high < self.least or self.most is not None and low > self.most
        return is_out or any(first <= low and high <= last for first, last in self.barred)

    def trimmed(self) -> Range | None:
        """With its ends moved over what is barred there. None if nothing is left."""
        least, most = self.least, self.most
        for first, last in sorted(self.barred):
            least = last + 1 if least is not None and first <= least <= last else least
        for first, last in sorted(self.barred, key=lambda one: -one[1]):
            most = first - 1 if most is not None and first <= most <= last else most
        return None if None not in (least, most) and least > most else Range(least, most, self.barred)


Ranges = Mapping[Terms, Range]


def shared(terms: Terms) -> tuple[Terms, int]:
    """(the terms without the factor that all of them share, that factor)"""
    factor = math.gcd(*(own for _, own in terms))
    factor = -factor if terms[0][1] < 0 else factor
    return tuple((symbol, own // factor) for symbol, own in terms), factor


def _of_unknown(value: Value, least: int | None, most: int | None) -> tuple[Terms, int | None, int | None]:
    """(the unknown part of a value, between which numbers it is if the value is between these two)"""
    key, factor = shared(value.terms)
    ends = [None if end is None else end - value.const for end in (least, most)]
    if factor < 0:
        ends = [None if end is None else -end for end in reversed(ends)]
    low, high = ends
    return key, None if low is None else -(-low // abs(factor)), None if high is None else high // abs(factor)


def _with(ranges: Ranges, key: Terms, known: Range) -> dict[Terms, Range]:
    """The ranges with what is known of an unknown now. If nothing is left of it, the code is never reached."""
    found, left = dict(ranges), known.trimmed()
    if left is not None and left != Range():
        found[key] = left
    return found


def narrowed(ranges: Ranges, value: Value, least: int | None, most: int | None) -> dict[Terms, Range]:
    """The ranges once a value is known to lie between two numbers."""
    if value.base or not value.terms:
        return dict(ranges)
    key, low, high = _of_unknown(value, least, most)
    was = ranges.get(key, Range())
    low = max((one for one in (low, was.least) if one is not None), default=None)
    high = min((one for one in (high, was.most) if one is not None), default=None)
    return _with(ranges, key, Range(low, high, was.barred))


def without(ranges: Ranges, value: Value, least: int, most: int) -> dict[Terms, Range]:
    """The ranges once a value is known not to lie between two numbers."""
    if value.base or not value.terms:
        return dict(ranges)
    key, low, high = _of_unknown(value, least, most)
    was = ranges.get(key, Range())
    return _with(ranges, key, was._replace(barred=was.barred | {(low, high)})) if low <= high else dict(ranges)


def either(one: Ranges, other: Ranges) -> dict[Terms, Range]:
    """What is known if one of the two holds."""
    found = {}
    for key in one.keys() & other.keys():
        first, second = one[key], other[key]
        low = None if None in (first.least, second.least) else min(first.least, second.least)
        high = None if None in (first.most, second.most) else max(first.most, second.most)
        rows = first.barred | second.barred | {
            (below.most + 1, above.least - 1) for below, above in ((first, second), (second, first))
            if below.most is not None and above.least is not None and below.most + 1 < above.least
        }  # fmt: skip
        rows = frozenset(row for row in rows if first.is_none_of(*row) and second.is_none_of(*row))
        if (known := Range(low, high, rows)) != Range():
            found[key] = known
    return found


def folded(ranges: Ranges, value: Value, end: int) -> tuple[Value, bool]:
    """(the value with the least, or with `end` 1 the most, of all that has a known one in its place,
    whether there was any)"""
    is_any = False
    for key, known in sorted(ranges.items(), key=lambda one: -len(one[0])):
        own = dict(value.terms)
        factor, rest = divmod(own.get(key[0][0], 0), key[0][1])
        if not factor or rest or any(own.get(symbol, 0) != each * factor for symbol, each in key):
            continue
        number = known[end if factor > 0 else 1 - end]
        if number is None:
            continue
        symbols = {symbol for symbol, _ in key}
        terms = tuple(one for one in value.terms if one[0] not in symbols)
        value, is_any = Value(value.const + number * factor, terms, value.base), True
    return value, is_any


def parts_of(ranges: Ranges, value: Value, end: int) -> tuple[tuple[Terms, int], ...]:
    """(some of the value's unknowns, the least or most of them together) of all that have a known one."""
    own, found = dict(value.terms), []
    for key, known in ranges.items():
        factor, rest = divmod(own.get(key[0][0], 0), key[0][1])
        if factor and not rest and all(own.get(symbol, 0) == each * factor for symbol, each in key):
            number = known[end if factor > 0 else 1 - end]
            if number is not None:
                found.append((tuple((symbol, own[symbol]) for symbol, _ in key), number * factor))
    return tuple(sorted(found, key=repr))


def least_of(ranges: Ranges, value: Value) -> Value | None:
    """The value with all that has a known least one at it, or None if nothing has."""
    found, is_any = folded(ranges, value, 0)
    return found if is_any else None


def most_of(ranges: Ranges, value: Value) -> int | None:
    """The most that the value's number can be, or None if it is not known."""
    found, _ = folded(ranges, value, 1)
    return None if found.terms else found.const
