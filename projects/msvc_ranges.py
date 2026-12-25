"""The ends of what an instruction makes of two numbers of which only the ends are known: a mask, a sum with a carry, a
product, a division or a shift.

They are exact, however far away they are: what is added or moved down later on is only right with these. Asked for
`is_near`, an end is left out that only a register's own makes, if it is further away than a program is long. That is
all that an index is judged by which may still be in its array: no function that divides any number by 10 is wrong for
it. """
from __future__ import annotations

from collections.abc import Collection
from itertools import product
from math import gcd
from operator import and_, or_, xor

from projects.msvc_looks import FAR
from projects.msvc_values import COUNT, START, Range, Ranges, Symbol, Terms, told_of

_MIXED = {"and": and_, "or": or_, "xor": xor}
_MOST_ROUNDS = 8  # in which one sum may tell of another
_FEW = 256  # pairs of numbers, which are then gone through
LEAST, MOST = -(1 << 31), (1 << 31) - 1
_ALL = 1 << 32
_ANY = Range()
Ends = tuple[int, int]


def mixed(name: str, one: Ends, other: Ends, *, is_near: bool = False) -> Range | None:
    """The ends of what `and`, `or` or `xor` makes of two numbers with these. None if it may be any."""
    if (one[1] - one[0] + 1) * (other[1] - other[0] + 1) <= _FEW:
        made = [_MIXED[name](*pair) for pair in product(*(range(least, most + 1) for least, most in (one, other)))]
        return Range(min(made), max(made))
    found, beside = _of_bits(name, one, other, is_near=is_near), None if is_near else _beside_number(name, one, other)
    if found is None or beside is None or found.least is None:
        return beside or found
    return Range(max(found.least, beside.least), min(found.most, beside.most))


def _of_bits(name: str, one: Ends, other: Ends, *, is_near: bool) -> Range | None:
    """The same as the bits tell that either of them may have."""
    if name == "and" and (tops := [most for least, most in (one, other) if least >= 0]):
        return Range(0, min(tops))
    if name == "or" and (below := [least for least, most in (one, other) if most < 0]):
        return Range(max(below), -1)
    ends = (*one, *other)
    bound = 1 << max((end if end >= 0 else ~end).bit_length() for end in ends)  # of bits that are not the sign's
    if bound <= MOST:
        return Range(-bound if min(ends) < 0 else 0, bound - 1)
    # What is not below 0 has no bits but those of the mask.
    tops = [least & MOST for least, most in (one, other) if least == most and (not is_near or least & MOST < FAR)]
    return Range(None, min(tops)) if name == "and" and tops else None


def _beside_number(name: str, one: Ends, other: Ends) -> Range | None:
    """The same if one of the two is a number: the bits that the other one has whatever it is stay as that makes
    them."""
    (number, _), (least, most) = (one, other) if one[0] == one[1] else (other, one)
    if one[0] != one[1] and other[0] != other[1] or (least < 0) != (most < 0):
        return None
    some = (1 << (least ^ most).bit_length()) - 1  # the bits that are open
    kept, own = _MIXED[name](least, number) & ~some, number & some
    return Range(kept + (own if name == "or" else 0), kept + (own if name == "and" else some))


def _told(ends: Collection[int]) -> Range | None:
    """The ends of what an instruction makes of numbers that are told. None if it may wrap."""
    least, most = min(ends), max(ends)
    return Range(least, most) if LEAST < least and most < MOST else None


def _is_told(*some: Ends) -> bool:
    """Whether both ends of each are more than those of any number of 32 bits."""
    return all(LEAST < least and most < MOST for least, most in some)


def carried(name: str, one: Ends, other: Ends) -> Range | None:
    """The same of `adc` and `sbb`, with a carry or without."""
    if name == "adc":
        return _told((one[0] + other[0], one[1] + other[1] + 1))
    return _told((one[0] - other[1] - 1, one[1] - other[0]))


def multiplied(one: Ends, other: Ends, *, is_same: bool) -> Range | None:
    """The same of a product, or of a square if `is_same`."""
    if not _is_told(one, other):
        return None
    ends = [first * second for first, second in (zip(one, one) if is_same else product(one, other))]
    return _told([*ends, 0] if is_same and one[0] < 0 < one[1] else ends)


def halves(name: str, one: Ends, other: Ends, *, is_near: bool = False) -> dict[str, Range]:
    """{register: the ends of what a product of 64 bits leaves there}. `mul` takes both for numbers without a sign."""
    is_told = _is_told(one, other)
    if name == "mul":
        one, other = unsigned(one), unsigned(other)
    ends = [first * second for first, second in product(one, other)]
    found = {"eax": _told(ends) if is_told else None, "edx": _told([end >> 32 for end in ends])}
    if is_near and not is_told and not _is_near(found["edx"]):
        return {}
    return {register: known for register, known in found.items() if known is not None}


def divided(name: str, one: Ends, by: Ends, *, is_near: bool = False) -> dict[str, Range]:
    """{register: the ends of what a division leaves there}. The rest has the sign of what is divided. `div` takes both
    for numbers without a sign."""
    if name == "div":
        one, by = unsigned(one), unsigned(by)
    # On either side of 0, by which nothing is divided, the greatest parts are those of the ends.
    sides = [side for side in ((by[0], min(by[1], -1)), (max(by[0], 1), by[1])) if side[0] <= side[1]]
    if not sides:
        return {}
    ends = [end for side in sides for end in side]
    most = max(map(abs, ends)) - 1
    rest = Range(-min(most, max(-one[0], 0)), min(most, max(one[1], 0)))
    signs = [(abs(end), 1 if end >= 0 else -1) for end in one]
    parts = [size // abs(end) * (sign if end > 0 else -sign) for size, sign in signs for end in ends]
    part, is_any = Range(min(parts), max(parts)), is_near and one in ((LEAST, MOST), (0, _ALL - 1))
    found = {"edx": rest if rest.most < MOST and rest.least > LEAST else None}
    found["eax"] = part if part.most < MOST and (not is_any or _is_near(part)) else None
    return {register: known for register, known in found.items() if known is not None}


def unsigned(ends: Ends) -> Ends:
    """The same ends of a number that is taken for one without a sign."""
    if ends[0] >= 0:
        return ends
    return (ends[0] + _ALL, ends[1] + _ALL) if ends[1] < 0 else (0, _ALL - 1)


def _is_near(ends: Range | None) -> bool:
    """Whether what is made of any number at all is less than a program is long: else that tells nothing."""
    return ends is not None and -FAR < ends.least and ends.most < FAR


def shifted(name: str, one: Ends, by: Ends, *, is_near: bool = False) -> Range | None:
    """The same of a shift by a number that is not told itself, of which only 5 bits count."""
    by = by if 0 <= by[0] and by[1] < 32 else (0, 31)
    if name == "shr" and one[0] < 0:
        if not by[0]:
            return None
        first, last = (0, _ALL - 1) if is_near else unsigned(one)
        return Range(first >> by[1], last >> by[0])
    if one[0] >= 0 and name != "shl":
        least, most = one[0] >> by[1], one[1] >> by[0]
        return Range(least, most if not is_near or one[1] < MOST or most < FAR else None)
    if not _is_told(one) and (name != "sar" or is_near and MOST >> by[0] >= FAR):
        return None
    return _told([end << each if name == "shl" else end >> each for end, each in product(one, by)])


# --- what a sum tells of what is in it ------------------------------------------------------------------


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
    may wrap. `is_plain`: a multiple of one unknown is taken for one that does not, which only speaks against a value."""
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
        is_exact = is_exact or is_plain and len(key) == 1
        step = gcd(*(own for _, own in key))  # what may wrap is still as often even as all in it are
        left = Range(low, high, known.barred).trimmed() if low <= high else None
        if left is None or (left := _in_steps(left, step if is_exact else step & -step)) is None:
            return None
        low, high = left.least, left.most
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
