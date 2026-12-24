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
MEET = "meet"  # and one for what a place holds where ways meet with different values
COUNT = "count"  # and one for how often a loop has gone round
_MOST_TERMS = 6


def _signed(number: int) -> int:
    return (number + 0x80000000 & 0xFFFFFFFF) - 0x80000000


@dataclass(frozen=True, slots=True)
class Value:
    """`base` is the variable whose start is counted from, or empty. The starts of others, and one that is not
    in it exactly once, are unknowns."""

    const: int = 0
    terms: Terms = ()
    base: str = ""

    def _factors(self) -> dict[Symbol, int]:
        """How often each unknown is in it, the start of its variable among them."""
        return {**dict(self.terms), **({(START, 0, self.base): 1} if self.base else {})}

    def plus(self, other: Value) -> Value | None:
        """None if the sum has too many unknowns."""
        factors = self._factors()
        for symbol, factor in other._factors().items():
            factors[symbol] = _signed(factors.get(symbol, 0) + factor)
        starts = [symbol for symbol, factor in factors.items() if symbol[0] == START and factor]
        base = starts[0][2] if len(starts) == 1 and factors[starts[0]] == 1 else ""
        terms = tuple(sorted(((s, f) for s, f in factors.items() if f and not (base and s == starts[0])), key=repr))
        if len(terms) > _MOST_TERMS:
            return None
        return Value(_signed(self.const + other.const), terms, base)

    def times(self, factor: int) -> Value | None:
        scaled = tuple((symbol, _signed(own * factor)) for symbol, own in self._factors().items())
        return Value().plus(Value(_signed(self.const * factor), scaled))

    def minus(self, other: Value) -> Value | None:
        return self.plus(other.times(-1))

    def renamed(self, values: Mapping[Symbol, Value]) -> Value | None:
        """With values in the place of some symbols, all at once."""
        found = Value(self.const, tuple(one for one in self.terms if one[0] not in values), self.base)
        for symbol, factor in self.terms:
            if symbol in values and found is not None:
                scaled = values[symbol].times(factor)
                found = scaled and found.plus(scaled)
        return found

    def replaced(self, symbol: Symbol, value: Value) -> Value | None:
        """With a value in the place of a symbol."""
        return self.renamed({symbol: value})

    def weight(self, name: str) -> int:
        """How often the address of a variable is in it: once in an address that was made from it, and never
        in a mere distance or in what has nothing to do with it."""
        return self._factors().get((START, 0, name), 0)

    def is_placed(self) -> bool:
        """Whether numbers can't tell of it, as it hangs on where a variable is: an address, or any sum of some.
        Only how far something else is from the start of one variable is a number like any other."""
        starts = [factor for symbol, factor in self.terms if symbol[0] == START]
        return bool(self.base) or bool(starts) and (starts != [-1] or len(self.terms) == 1)

    def may_be_address(self) -> bool:
        """Or what is left of one that was subtracted, from which it can be made again."""
        return bool(self.base) or any(symbol[0] in (MEET, START) for symbol, _ in self.terms)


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


def _undivided(value: Value) -> tuple[Terms, int]:
    """(the unknown part of a value with its factors as they are, 1 or -1 for the way that it then counts)"""
    way = -1 if value.terms[0][1] < 0 else 1
    return tuple((symbol, own * way) for symbol, own in value.terms), way


def _with(ranges: Ranges, key: Terms, known: Range) -> dict[Terms, Range] | None:
    """The ranges with what is known of an unknown now. None if nothing is left of it: the code is never
    reached then, and what was known before must not stand for it."""
    left = known.trimmed()
    if left is None:
        return None
    return {**ranges, key: left} if left != Range() else dict(ranges)


def narrowed(ranges: Ranges, value: Value, least: int | None, most: int | None) -> dict[Terms, Range] | None:
    """The ranges once a value is known to lie between two numbers. None if it never does."""
    if value.is_placed():
        return dict(ranges)
    if not value.terms:
        is_out = least is not None and value.const < least or most is not None and value.const > most
        return None if is_out else dict(ranges)
    key, low, high = _of_unknown(value, least, most)
    if any(symbol[0] != COUNT for symbol, _ in value.terms):
        # A multiple of 32 bits may be small though the unknown is not: only the multiple is known then.
        key, way = _undivided(value)
        ends = [None if end is None else (end - value.const) * way for end in (least, most)]
        low, high = ends[::way]
    was = ranges.get(key, Range())
    low = max((one for one in (low, was.least) if one is not None), default=None)
    high = min((one for one in (high, was.most) if one is not None), default=None)
    return _with(ranges, key, Range(low, high, was.barred))


def without(ranges: Ranges, value: Value, least: int, most: int) -> dict[Terms, Range] | None:
    """The ranges once a value is known not to lie between two numbers. None if it always does."""
    if value.is_placed():
        return dict(ranges)
    if not value.terms:
        return None if least <= value.const <= most else dict(ranges)
    found: dict[Terms, Range] | None = dict(ranges)
    key, low, high = _of_unknown(value, least, most)
    whole, way = _undivided(value)
    row = tuple(sorted(((least - value.const) * way, (most - value.const) * way)))
    for terms, barred in {key: (low, high), whole: row}.items():  # no such number has a multiple in the row
        was = ranges.get(terms, Range())
        if found is not None and barred[0] <= barred[1]:
            found = _with(found, terms, was._replace(barred=was.barred | {barred}))
    return found


def learned(ranges: Ranges, value: Value, known: Range) -> dict[Terms, Range] | None:
    """The ranges once all of this is known of a value. None if it can't be."""
    found = narrowed(ranges, value, known.least, known.most)
    for row in known.barred:
        found = found if found is None else without(found, value, *row)
    return found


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
