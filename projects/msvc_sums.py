"""What sums and multiples tell of the unknowns in them: each by the ends of all others, and several of them together.
That `a + b`, `b + d` and `a + d` are all 1 is never so, though each of them may be.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from itertools import product
from math import gcd

from projects.msvc_ranges import LEAST, MOST, Ends, rows_in
from projects.msvc_values import COUNT, START, Range, Ranges, Symbol, Terms, shared, told_of

_MOST_ROUNDS = 8  # in which one sum may tell of another
_MOST_SUMS = 48  # that are put together from others
_MOST_TRIED = 4096  # numbers of all unknowns together, which are then gone through
_ANY = Range()


def settled(ranges: Ranges, *, is_plain: bool = False) -> dict[Terms, Range] | None:
    """The same as `apart`, asked again as long as that tells more: what one sum leaves of an unknown tells of others."""
    found: dict[Terms, Range] | None = dict(ranges)
    for _ in range(_MOST_ROUNDS):
        was, found = found, apart(found, is_plain=is_plain)
        if found is None or found == was:
            break
    return found


def _in_steps(known: Range, step: int) -> Range | None:
    """What is left of something with two ends that is always so many times a whole number. None if that is nothing."""
    left: Range | None = known
    while left is not None:
        least, most = -(-left.least // step) * step, left.most // step * step
        if least > most:
            return None
        if (least, most) == left[:2]:
            break
        left = Range(least, most, left.barred).trimmed()
    return left


def apart(ranges: Ranges, *, is_plain: bool = False) -> dict[Terms, Range] | None:
    """The ranges with what each sum, or multiple, tells of any unknown in it by the ends of all others. None if they
    contradict each other. How often a loop goes round is a number of any size: only the least of it is told if the sum
    may wrap. `is_plain`: a multiple, or a sum of some, is taken for one that does not, which only speaks against a value."""
    found: dict[Terms, Range] | None = dict(ranges)
    for key, known in ranges.items():
        if len(key) < 2 and key[0][1] == 1:
            continue
        kinds = {symbol[0] for symbol, _ in key}
        if START in kinds or kinds == {COUNT}:
            continue
        low, high = LEAST if known.least is None else known.least, MOST if known.most is None else known.most
        ends = [_ends_in(found, symbol, own) for symbol, own in key]
        is_exact = None not in ends and LEAST <= sum(one[0] for one in ends) and sum(one[1] for one in ends) <= MOST
        if is_exact:  # it does not wrap, and what is barred may leave less of what it can be
            low, high = max(low, sum(one[0] for one in ends)), min(high, sum(one[1] for one in ends))
        is_exact = is_exact or is_plain and COUNT not in kinds
        step = gcd(*(own for _, own in key))  # what may wrap is still as often even as all in it are
        left = Range(low, high, known.barred).trimmed() if low <= high else None
        if left is None or (left := _in_steps(left, step if is_exact else step & -step)) is None:
            return None
        low, high = left.least, left.most
        if is_plain and is_exact and step > 1:  # what all in it are a multiple of tells of the sum without that
            whole, by = shared(key)
            least, most = sorted((low // by, high // by))
            if (found := told_of(found, whole, Range(least, most))) is None:
                return None
        for at, (symbol, own) in enumerate(key):
            others = ends[:at] + ends[at + 1 :]
            if None in others:
                continue
            first, last = low - sum(one[1] for one in others), high - sum(one[0] for one in others)
            if is_exact or symbol[0] != COUNT and abs(own) == 1 and LEAST <= first and last <= MOST:
                first, last = (first, last) if own > 0 else (-last, -first)
                left = Range(-(-first // abs(own)), last // abs(own))
            elif symbol[0] == COUNT and (first if own > 0 else -last) > 0:
                left = Range(-(-(first if own > 0 else -last) // abs(own)))
            else:
                continue
            found = told_of(found, ((symbol, 1),), left)
            if found is None:
                return None
            ends[at] = _ends_in(found, symbol, own)
    return found


def _ends_in(ranges: Ranges, symbol: Symbol, factor: int) -> Ends | None:
    """The ends of what an unknown adds to a sum. None if it has no most."""
    least, most, _ = ranges.get(((symbol, 1),), _ANY)
    if symbol[0] == COUNT:
        least = least or 0
        if most is None:
            return None
    ends = (LEAST if least is None else least) * factor, (MOST if most is None else most) * factor
    return min(ends), max(ends)


# --- several sums together -------------------------------------------------------------------------------------


def are_refuted(ranges: Ranges) -> bool:
    """Whether what is told of some sums, and of the unknowns in them, can't all be so."""
    found = settled(ranges)
    return found is None or any(not _may_be(some) for some in _together(found))


def _together(ranges: Ranges) -> Iterable[dict[Terms, Range]]:
    """The sums that share an unknown with others, with what is told of each unknown in them. Those that may wrap at 32
    bits are left out, as nothing adds up in them."""
    groups: list[tuple[set[Symbol], dict[Terms, Range]]] = []
    for key, known in ranges.items():
        ends = [_ends_in(ranges, symbol, own) for symbol, own in key]
        if len(key) < 2 or any(symbol[0] == START for symbol, _ in key) or None in ends:
            continue
        low, high = sum(one[0] for one in ends), sum(one[1] for one in ends)
        if LEAST <= low and high <= MOST:
            held, sums = {symbol for symbol, _ in key}, {key: _within(known, low, high)}
            for each in [one for one in groups if one[0] & held]:
                groups.remove(each)
                held, sums = held | each[0], sums | each[1]
            groups.append((held, sums))
    for held, sums in groups:
        if len(sums) > 1:
            alone = {((one, 1),): _within(ranges.get(((one, 1),), _ANY), *_ends_in(ranges, one, 1)) for one in held}
            yield sums | alone


def _within(known: Range, low: int, high: int) -> Range:
    """The same with both ends told."""
    least, most, barred = known
    return Range(low if least is None else max(low, least), high if most is None else min(high, most), barred)


def _may_be(told: Mapping[Terms, Range]) -> bool:
    """Whether some whole numbers fit all of these sums, as far as that is found out."""
    sizes = {key[0][0]: known.most - known.least + 1 for key, known in told.items() if len(key) == 1}
    if any(size <= 0 for size in sizes.values()):
        return False
    tried = 1
    for size in sizes.values():
        tried *= size
    return _is_met(told, [*sizes]) if tried <= _MOST_TRIED else _adds_up(told)


def _is_met(told: Mapping[Terms, Range], symbols: list[Symbol]) -> bool:
    """Whether any numbers of these unknowns fit, once all are gone through."""
    rows = [[one for first, last in rows_in(told[((symbol, 1),)]) for one in range(first, last + 1)] for symbol in symbols]
    sums = [([symbols.index(one) for one, _ in key], [own for _, own in key], known) for key, known in told.items()
            if len(key) > 1]  # fmt: skip
    return any(
        all(_is_one_of(sum(numbers[at] * own for at, own in zip(places, factors)), known) for places, factors, known in sums)
        for numbers in product(*rows)
    )


def _is_one_of(number: int, known: Range) -> bool:
    return known.least <= number <= known.most and not any(first <= number <= last for first, last in known.barred)


def _adds_up(told: Mapping[Terms, Range]) -> bool:
    """Whether the sums still have a least that is no more than their most when one unknown after the other is taken out
    of them, by putting each two with it together so that it is gone."""
    left: dict[Terms, Ends] = {key: (known.least, known.most) for key, known in told.items()}
    while left:
        among: dict[Symbol, list[Terms]] = defaultdict(list)
        for key in left:
            for symbol, _ in key:
                among[symbol].append(key)
        symbol, some = min(among.items(), key=lambda one: (len(one[1]), repr(one[0])))
        rows = [(dict(key), left.pop(key)) for key in some]
        for at, one in enumerate(rows):
            for other in rows[at + 1 :]:
                if (made := _without(symbol, one, other)) is None:
                    return False
                key, (low, high) = made
                was = left.get(key, (low, high))
                if key:
                    left[key] = max(low, was[0]), min(high, was[1])
                if key and left[key][0] > left[key][1]:
                    return False
        if len(left) > _MOST_SUMS:
            return True
    return True


_Sum = tuple[dict[Symbol, int], Ends]


def _without(symbol: Symbol, one: _Sum, other: _Sum) -> tuple[Terms, Ends] | None:
    """Two sums put together so that an unknown is in neither any more, divided by what all in it are a multiple of.
    None if that is no whole number."""
    (first, ends), (second, others) = one, other
    by, less = second[symbol], -first[symbol]
    low = min(end * by for end in ends) + min(end * less for end in others)
    high = max(end * by for end in ends) + max(end * less for end in others)
    made = {each: first.get(each, 0) * by + second.get(each, 0) * less for each in {**first, **second}}
    terms = tuple(sorted(((each, own) for each, own in made.items() if own), key=repr))
    if not terms:
        return ((), (low, high)) if low <= 0 <= high else None
    key, step = shared(terms)
    low, high = (low, high) if step > 0 else (-high, -low)
    low, high = -(-low // abs(step)), high // abs(step)
    return (key, (low, high)) if low <= high else None
