"""What a register holds, as far as its code tells: a variable's address, a number, and multiples of what
nobody knows. `arr[i * 3 - 1]` is `arr`, -4 and 12 times one unknown.
"""
from __future__ import annotations

import math
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import NamedTuple

# (what it is, the instruction or block that made it, where it was put)
Symbol = tuple[str, int, "str | int | Value | tuple[str, str | int | Value]"]
Terms = tuple[tuple[Symbol, int], ...]  # each symbol with its factor
START = "start"  # what a symbol is that stands for the address of a variable
MEET = "meet"  # and one for what a place holds where ways meet with different values
COUNT = "count"  # and one for how often a loop has gone round
_MOST_TERMS = 6
_LEAST, _MOST, _ALL = -(1 << 31), (1 << 31) - 1, 1 << 32  # numbers of 32 bits, and how many there are
_MOST_WRAPS = 64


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
        Only how far one pointer is from the start of a variable is a number like any other. What is no pointer
        stands there as a multiple, or is how often a loop went round."""
        starts = [factor for symbol, factor in self.terms if symbol[0] == START]
        pointers = [symbol for symbol, factor in self.terms if factor == 1 and symbol[0] not in (START, COUNT)]
        return bool(self.base) or bool(starts) and (starts != [-1] or len(pointers) != 1)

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
    """The least and the most, where they are known, and rows of numbers that it is none of. What is known of a sum
    that wraps may leave numbers at both ends, with a row between them: it then has no least and no most."""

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


def _is_rounds(terms: Terms) -> bool:
    """Whether a sum only grows with how often loops went round: it is then a whole number of any size."""
    return all(symbol[0] == COUNT for symbol, _ in terms) and len({own > 0 for _, own in terms}) == 1


def _rows(value: Value, least: int, most: int) -> tuple[Terms, list[tuple[int, int]]]:
    """(the unknown part of a value, the rows of numbers that it can be if the value is between these two). It
    wraps at 32 bits, and so does the value: there are two rows then, one at either end of the numbers."""
    way = -1 if value.terms[0][1] < 0 else 1
    key = tuple((symbol, own * way) for symbol, own in value.terms)
    least, most = max(least, _LEAST), min(most, _MOST)
    if least > most:
        return key, []
    if most - least == _ALL - 1:
        return key, [(_LEAST, _MOST)]
    first = _signed(least - value.const if way > 0 else value.const - most)
    last = first + most - least
    return key, [(first, last)] if last <= _MOST else [(_LEAST, last - _ALL), (first, _MOST)]


def _rounds(value: Value, least: int, most: int, start: int) -> tuple[Terms, int, int, int]:
    """(the unknown part of a value that grows with the rounds of loops, the least from `start` on that it can be
    if the value is between these two, the last one in that row, the first one of the next). The value wraps at
    32 bits, but what is counted does not."""
    key, factor = shared(value.terms)
    low, high = max(least, _LEAST) - value.const, min(most, _MOST) - value.const
    if factor < 0:
        low, high, factor = -high, -low, -factor
    low, high = (end + _ALL * max((start * factor - high) // _ALL, 0) for end in (low, high))
    for _ in range(_MOST_WRAPS):
        first, last = max(-(-low // factor), start), high // factor
        low, high = low + _ALL, high + _ALL
        if first <= last:
            return key, first, last, -(-low // factor)
    return key, max(-(-low // factor), start), _ALL, _ALL  # what is behind that is left open


def _with(ranges: Ranges, key: Terms, known: Range) -> dict[Terms, Range] | None:
    """The ranges with what is known of an unknown now. None if nothing is left of it: the code is never
    reached then, and what was known before must not stand for it."""
    left = fitted(key, known)
    if left is None:
        return None
    return {**ranges, key: left} if left != Range() else dict(ranges)


def fitted(key: Terms, known: Range) -> Range | None:
    """What is known of an unknown, with its ends moved over what is barred there. None if nothing is left."""
    if _is_rounds(key):
        return known.trimmed()
    # A number of 32 bits, whose ends may be barred as any others.
    least, most = _LEAST if known.least is None else known.least, _MOST if known.most is None else known.most
    left = Range(least, most, known.barred).trimmed()
    if left is None:
        return None
    low, high = None if left.least == _LEAST else left.least, None if left.most == _MOST else left.most
    return Range(low, high, left.barred)


def told_of(ranges: Ranges, key: Terms, known: Range) -> dict[Terms, Range] | None:
    """The ranges once more is known of one that they are of, or may be of. None if it can't be."""
    was = ranges.get(key, Range())
    low = max((one for one in (known.least, was.least) if one is not None), default=None)
    high = min((one for one in (known.most, was.most) if one is not None), default=None)
    return _with(ranges, key, Range(low, high, was.barred | known.barred))


def narrowed(ranges: Ranges, value: Value, least: int | None, most: int | None) -> dict[Terms, Range] | None:
    """The ranges once a value is known to lie between two numbers. None if it never does."""
    if value.is_placed():
        return dict(ranges)
    if not value.terms:
        is_out = least is not None and value.const < least or most is not None and value.const > most
        return None if is_out else dict(ranges)
    least, most = _LEAST if least is None else least, _MOST if most is None else most
    if least > most:
        return None
    if _is_rounds(value.terms):
        was = ranges.get(shared(value.terms)[0], Range())
        key, first, last, after = _rounds(value, least, most, max(was.least or 0, 0))
        return told_of(ranges, key, Range(first, None, _row(last + 1, after - 1)))
    key, rows = _rows(value, least, most)
    was = ranges.get(key, Range())
    rows = [row for row in rows if not was.is_none_of(*row)]
    if not rows:
        return None
    if len(rows) > 1:
        return told_of(ranges, key, Range(rows[0][0], rows[1][1], _row(rows[0][1] + 1, rows[1][0] - 1)))
    return told_of(ranges, key, Range(*rows[0]))


def _row(first: int, last: int) -> frozenset[tuple[int, int]]:
    return frozenset({(first, last)} if first <= last else ())


def without(ranges: Ranges, value: Value, least: int, most: int) -> dict[Terms, Range] | None:
    """The ranges once a value is known not to lie between two numbers. None if it always does."""
    if value.is_placed():
        return dict(ranges)
    if not value.terms:
        return None if least <= value.const <= most else dict(ranges)
    # Whatever multiple is in the row without wrapping is none: that tells of the unknown itself.
    key, factor = shared(value.terms)
    low, high = sorted((least - value.const, most - value.const), reverse=factor < 0)
    barred = {key: _row(-(-low // factor), high // factor) if least <= most else frozenset()}
    if not _is_rounds(value.terms):
        whole, rows = _rows(value, least, most)
        barred[whole] = barred.get(whole, frozenset()) | frozenset(rows)
    found: dict[Terms, Range] | None = dict(ranges)
    for terms, some in barred.items():
        if found is not None and some:
            found = told_of(found, terms, Range(barred=some))
    return found


def learned(ranges: Ranges, value: Value, known: Range) -> dict[Terms, Range] | None:
    """The ranges once all of this is known of a value. None if it can't be."""
    found = narrowed(ranges, value, known.least, known.most) if known[:2] != (None, None) else dict(ranges)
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


def _turned(known: Range, factor: int, const: int) -> tuple[int, int] | None:
    """The least and the most that a number of 32 bits is of which this is known, or that less than 0, with another
    one added to it. It wraps, and so what is barred in the middle may end up at either end. None if it is none."""
    low, high = _LEAST if known.least is None else known.least, _MOST if known.most is None else known.most
    rows, at = [], low
    for first, last in sorted(known.barred):
        if at < first <= high:
            rows.append((at, first - 1))
        at = max(at, last + 1)
    rows += [(at, high)] if at <= high else []
    found: list[tuple[int, int]] = []
    for first, last in rows:
        start = _signed(first + const if factor > 0 else const - last)
        end = start + last - first
        found += [(start, end)] if end <= _MOST else [(start, _MOST), (_LEAST, end - _ALL)]
    return (min(one[0] for one in found), max(one[1] for one in found)) if found else None


class _Part(NamedTuple):
    """Some of a value's unknowns, how often they are in it, and what is known of them."""

    key: Terms
    factor: int
    known: Range

    def end(self, end: int) -> int | None:
        """What it adds to the least (0) or the most (1) of the value, if a comparison tells that."""
        number = self.known[end if self.factor > 0 else 1 - end]
        return None if number is None else number * self.factor

    def limits(self) -> tuple[int, int] | None:
        """The least and the most that it adds. None for what is counted without an end."""
        low, high = self.known[:2]
        if not _is_rounds(self.key):  # a number of 32 bits has ends, though none was told
            low, high = _LEAST if low is None else low, _MOST if high is None else high
        if low is None or high is None:
            return None
        first, last = sorted((low * self.factor, high * self.factor))
        return first, last

    def turned(self, const: int, end: int) -> int | None:
        """The least or the most of its sum with a number, however that wraps, if it is in the value once."""
        ends = _turned(self.known, self.factor, const) if abs(self.factor) == 1 and not _is_rounds(self.key) else None
        if ends is None or ends[end] in (_LEAST, _MOST):
            return None
        own = _signed((ends[end] - const) * self.factor)  # which is no end where nothing but 32 bits makes it one
        is_told = own != (_LEAST if self.known.least is None else None) and own != (
            _MOST if self.known.most is None else None
        )
        return ends[end] if is_told else None


def _never_wraps(const: int, parts: list[_Part]) -> bool:
    limits = [part.limits() for part in parts]
    if None in limits:
        return False
    return _LEAST <= const + sum(one[0] for one in limits) and const + sum(one[1] for one in limits) <= _MOST


def folded(ranges: Ranges, value: Value, end: int, *, is_sure: bool = True) -> tuple[Value, bool]:
    """(the value with the least, or with `end` 1 the most, of all that has a known one in its place, whether
    there was any but counts). It is only sure if the exact sum can't leave the numbers of 32 bits, whatever each
    part is: what may wrap is left as unknown. Without `is_sure` it is what the comparisons alone tell, which may
    only speak against a value."""
    own, found = dict(value.terms), []
    known_ones = [part for one in ranges.items() if (part := _part(own, *one)) is not None]
    order = (lambda one: (_is_rounds(one.key), is_sure and abs(one.factor), -len(one.key)))  # fmt: skip
    for part in sorted(known_ones, key=order):
        if part.end(end) is None and part.turned(value.const, end) is None or _part(own, part.key, part.known) != part:
            continue
        found.append(part)
        for symbol, _ in part.key:
            del own[symbol]
    # What is told of one side of a part proves nothing of a sum with others, nor of how far ahead an index that may
    # have any most is brought back. The most of one part and a number is exact, and its least is asked for as well.
    is_sum = is_sure and (len(found) + len(own) > 1 or value.const != 0 and not end)
    is_open = is_sum and any(None in part.known[:2] for part in found)
    if len(found) == 1 and not own and not is_open and (number := found[0].turned(value.const, end)) is not None:
        return _put_in(value, found, number), True
    found = [part for part in found if part.end(end) is not None]
    left: list[_Part] = []
    if is_sure and (is_open or not _never_wraps(value.const, found)):
        kept = [part for part in found if None not in part.known[:2]]
        kept = kept if _never_wraps(value.const, kept) else []
        found, left = kept, [part for part in found if part not in kept]
    number = value.const + sum(part.end(end) for part in found)
    return _put_in(value, found, number, left), any(not _is_rounds(part.key) for part in found)


def _part(own: Mapping[Symbol, int], key: Terms, known: Range) -> _Part | None:
    """What is known of some unknowns as a part of a value that has them in it so often. None if it is none."""
    factor, rest = divmod(own.get(key[0][0], 0), key[0][1])
    is_in = factor and not rest and all(own.get(symbol, 0) == each * factor for symbol, each in key)
    return _Part(key, factor, known) if is_in else None


def _put_in(value: Value, parts: list[_Part], const: int, left: Collection[_Part] = ()) -> Value:
    """The value without the parts that are told, and with one unknown in the place of each that may wrap and that
    comparisons tell as a whole: it is an index that nothing is known of, whatever it was made of."""
    left = [part for part in left if len(part.key) > 1 or _is_rounds(part.key)]
    gone = {symbol for part in (*parts, *left) for symbol, _ in part.key}
    terms = [one for one in value.terms if one[0] not in gone]
    for part in left:
        way = 1 if part.factor > 0 else -1
        terms.append((("sum", 0, Value(0, tuple((symbol, own * way) for symbol, own in part.key))), abs(part.factor)))
    return Value(const, tuple(sorted(terms, key=repr)), value.base)


def parts_of(ranges: Ranges, value: Value, end: int) -> tuple[tuple[Terms, int], ...]:
    """(some of the value's unknowns, the least or most of them together) of all that have a known one, as the
    comparisons alone tell. They only ever speak against a value."""
    own = dict(value.terms)
    parts = [part for one in ranges.items() if (part := _part(own, *one)) is not None and part.end(end) is not None]
    return tuple(sorted(((tuple((one, own[one]) for one, _ in part.key), part.end(end)) for part in parts), key=repr))


def least_of(ranges: Ranges, value: Value) -> int | None:
    """The least that the value's number is, or None if it is not known."""
    found, _ = folded(ranges, value, 0)
    return None if found.terms else found.const


def most_of(ranges: Ranges, value: Value, *, is_sure: bool = True) -> int | None:
    """The most that the value's number can be, or None if it is not known."""
    found, _ = folded(ranges, value, 1, is_sure=is_sure)
    return None if found.terms else found.const
