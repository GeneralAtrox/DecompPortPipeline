"""What a comparison of only some bits of a number tells of the number: `(v & 0xff00) == 0x500`, or `(short)(v >> 16) == 1`.

A mask, a shift, a `char` and a `short` all look at some bits of an unknown, moved down and with a sign or without. What a
comparison tells of such a look leaves all other bits open. It may still leave no number that is an index of an array.
"""
from __future__ import annotations

from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from typing import NamedTuple

from projects.msvc_values import Range, Ranges, Symbol, Terms, Value, narrowed, without

_BITS = 32
_ALL = (1 << _BITS) - 1
_SIGN = 1 << _BITS - 1
_FEW = 4  # bits, whose numbers are all gone through
_MOST_TRIED = 1024  # numbers that an index may be
# Bytes, which no program is long: an end that is further away than that tells no more than none does.
FAR = 1 << 27
_ANY = Range()
Ends = tuple["int | None", "int | None"]


class Look(NamedTuple):
    """The bits of `mask` in the sum of a number and `more`, moved down `by` so many. `top` is the bit that then is the
    sign, or None if there is none. With a `way` of -1 it is that less the number."""

    mask: int = _ALL
    by: int = 0
    top: int | None = _BITS - 1
    more: int = 0
    way: int = 1

    @property
    def is_high(self) -> bool:
        """Whether it has the topmost bit in it, so that its ends are ends of the number itself."""
        return bool(self.mask & _SIGN)

    @property
    def rest(self) -> int:
        """The bits that it leaves out."""
        return _ALL & ~self.mask


def mask_look(mask: int, size: int) -> Look:
    """What a mask leaves of so many bytes, as a number with a sign if it leaves that."""
    mask &= (1 << 8 * size) - 1
    return Look(mask, 0, 8 * size - 1 if mask >> 8 * size - 1 else None)


def shift_look(name: str, by: int) -> Look:
    """What `shr` or `sar` leaves."""
    return Look(_ALL & -1 << by, by, _BITS - 1 - by if name == "sar" else None)


def part_look(at: int, size: int) -> Look:
    """So many bytes, with so many ahead of them, as a number with a sign."""
    return Look((1 << 8 * size) - 1 << 8 * at, 8 * at, 8 * size - 1)


def _signed(raw: int, top: int | None) -> int:
    return raw - (2 << top) if top is not None and raw >> top & 1 else raw


def number_of(look: Look, number: int) -> int:
    """What a look gives of a number."""
    return _signed((number * look.way + look.more & look.mask) >> look.by, look.top)


def _bits_of(look: Look, number: int) -> int:
    """What the bits of the mask are where a look gives a number that it can give."""
    return (number & _ALL if look.top is None else number & (2 << look.top) - 1) << look.by


def _sides(look: Look) -> tuple[int, int]:
    """(the bit of the sign or 0, all others) of the numbers that a look gives"""
    full = look.mask >> look.by
    sign = full & 1 << look.top if look.top is not None else 0
    return sign, full & ~sign


def ends_of(look: Look) -> tuple[int, int]:
    """The least and the most that a look can give of any number."""
    sign, others = _sides(look)
    return -sign, others


def first_match(least: int, mask: int, bits: int) -> int | None:
    """The first number without a sign, from the `least` on, that has these `bits` in the mask."""
    if not (odd := (least ^ bits) & mask):
        return least
    for at in range(odd.bit_length() - 1, _BITS):
        if not least >> at & 1 and (not mask >> at & 1 or bits >> at & 1):
            return least >> at + 1 << at + 1 | 1 << at | bits & (1 << at) - 1
    return None


def next_of(look: Look, number: int) -> int | None:
    """The least that a look can give, from a number on."""
    sign, others = _sides(look)
    if number < 0 and sign:
        low = first_match(max(number + sign, 0), _ALL & ~others, 0)
        if low is not None:
            return low - sign
    return first_match(max(number, 0), _ALL & ~others, 0)


def last_of(look: Look, number: int) -> int | None:
    """The most that it can give, up to a number."""
    sign, others = _sides(look)
    if number >= 0:
        return _ALL & ~first_match(_ALL & ~min(number, _ALL), _ALL & ~others, _ALL & ~others)
    if not sign or number < -sign:
        return None
    return (_ALL & ~first_match(_ALL & ~(number + sign), _ALL & ~others, _ALL & ~others)) - sign


def numbers_of_few(look: Look) -> list[int] | None:
    """All numbers that a look can give, if it only has few bits."""
    if look.mask.bit_count() > _FEW:
        return None
    found, one = [], next_of(look, ends_of(look)[0])
    while one is not None:
        found.append(one)
        one = next_of(look, one + 1)
    return found


def over(outer: Look, inner: Look) -> Look | None:
    """A look at what another one gave, as a look at the number itself. None if it is none."""
    own, top = outer.mask, inner.top
    if outer.more or outer.way < 0:  # the low bits of a sum hang on nothing but the low bits of what is added
        is_low = not (inner.by or own & ~inner.mask or inner.mask & inner.mask + 1)
        more = (outer.more + inner.more * outer.way) & _ALL
        return outer._replace(more=more, way=outer.way * inner.way) if is_low else None
    kept = (own if top is None else own & (2 << top) - 1) << inner.by & inner.mask
    if top is None or not own >> top + 1:
        return Look(kept, inner.by + outer.by, outer.top, inner.more, inner.way)
    # The bits above are all the same as the sign: of these a look has to take each up to its own.
    last = None if outer.top is None else outer.top + outer.by
    if last is None or last < top or top < outer.by or own >> top != (2 << last - top) - 1:
        return None
    return Look(kept, inner.by + outer.by, top - outer.by, inner.more, inner.way)


def in_common(look: Look, known: Range, own: Look) -> tuple[Look, Range] | None:
    """(a look at what another one gives of the same number, what it gives) of the bits that both look at, as far as the
    ends of the one tell them: those that are the same in all numbers from the least to the most. None if there are
    none."""
    ends = ends_of(look)
    least, most = (end if one is None else one for one, end in zip(known[:2], ends))
    if own[3:] != look[3:] or least > most or (least < 0) != (most < 0):
        return None
    first, last = max(least, ends[0]), min(most, ends[1])
    open_ = (1 << (first ^ last).bit_length()) - 1 << look.by
    mask = look.mask & own.mask & ~open_
    if not mask:
        return None
    number = (_bits_of(look, first) & mask) >> own.by
    return Look(mask >> own.by, 0, None), Range(number, number)


class Fact(NamedTuple):
    """What is known of a look at an unknown."""

    symbol: Symbol
    look: Look
    known: Range

    def told(self) -> Iterator[int]:
        """The ends that anything but the bits themselves tells of it, each as a number that the look can give."""
        least, most = ends_of(self.look)
        if self.known.least is not None and self.known.least > least:
            yield from filter(lambda one: one is not None and one <= most, [next_of(self.look, self.known.least)])
        if self.known.most is not None and self.known.most < most:
            yield from filter(lambda one: one is not None, [last_of(self.look, self.known.most)])

    def left(self) -> list[int] | None:
        """All numbers that it may still give, if only few bits are looked at."""
        every = numbers_of_few(self.look)
        return None if every is None else [one for one in every if not self.known.is_none_of(one, one)]


def _may_be(least: int, most: int, look: Look, mask: int, bits: int) -> bool:
    """Whether any number between two has these bits, where a look finds them."""
    first = (least if look.way > 0 else -most) + look.more & _ALL
    last = first + most - least
    rows = (first, min(last, _ALL)), (0, last - _ALL - 1)
    return any(
        low <= high and (found := first_match(low, mask, bits)) is not None and found <= high for low, high in rows
    )


def _is_any_left(facts: Collection[Fact], least: int, most: int) -> bool:
    """Whether what is told leaves any number between two. It does if they are too many to ask for each."""
    if most - least >= _MOST_TRIED:
        return True
    numbers = ([number_of(fact.look, one) for fact in facts] for one in range(least, most + 1))
    return any(not any(fact.known.is_none_of(one, one) for fact, one in zip(facts, some)) for some in numbers)


def is_possible(facts: Iterable[Fact], least: int, most: int) -> bool:
    """Whether an unknown may be between two numbers for all that looks at it tell: at each end that is told, beside
    what is told of others exactly."""
    every = [*facts]
    facts = [fact for fact in every if fact.look.rest]
    exact: dict[tuple[int, int], tuple[int, int]] = {}  # {(what is added, which way it goes): (mask, bits)}
    for fact in facts:
        if len(told := {*fact.told()}) == 1 and fact.known.least == fact.known.most:
            mask, bits = exact.get(fact.look[3:], (0, 0))
            own = _bits_of(fact.look, *told)
            if (bits ^ own) & mask & fact.look.mask:
                return True  # no way leads there
            exact[fact.look[3:]] = mask | fact.look.mask, bits | own

    def may_be(look: Look, number: int) -> bool:
        mask, bits = exact.get(look[3:], (0, 0))
        own = _bits_of(look, number)
        return not (bits ^ own) & mask & look.mask and _may_be(least, most, look, mask | look.mask, bits | own)

    for fact in facts:
        if not all(may_be(fact.look, one) for one in fact.told()):
            return False
        left = fact.left()
        if left and not any(may_be(fact.look, one) for one in left):
            return False
    return _is_any_left(every, least, most)


def _numbers_left(facts: Sequence[Fact]) -> list[int]:
    """All that an unknown may be for what is told of it, if its own ends leave only few numbers. Else nothing."""
    own = [fact.known for fact in facts if fact.look == Look()]
    least = max((one.least for one in own if one.least is not None), default=None)
    most = min((one.most for one in own if one.most is not None), default=None)
    if None in (least, most) or most - least >= _MOST_TRIED:
        return []
    return [
        one for one in range(least, most + 1)
        if not any(fact.known.is_none_of(*(number_of(fact.look, one),) * 2) for fact in facts)
    ]  # fmt: skip


def may_be_in(value: Value, facts: Sequence[Fact], last: int) -> bool:
    """Whether the one unknown in an address may be such that this is one of a variable, whose last one is given, for
    all that is told of its bits. Of others nothing is told."""
    facts = [fact for fact in facts if len(value.terms) == 1 and fact.symbol == value.terms[0][0]]
    if all(not fact.look.rest and not fact.known.barred for fact in facts):
        return True
    factor = value.terms[0][1]
    first, end = (-value.const, last - value.const)[:: 1 if factor > 0 else -1]
    least, most, barred = -(-first // factor), end // factor, frozenset()
    if (some := _numbers_left(facts)) and least <= some[0] and some[-1] <= most:
        return True
    for fact in facts:
        if fact.look == Look():
            least = least if fact.known.least is None else max(least, fact.known.least)
            most = most if fact.known.most is None else min(most, fact.known.most)
            barred |= fact.known.barred
    if least > most:
        return True
    left = Range(least, most, barred).trimmed()
    return left is not None and is_possible(facts, left.least, left.most)


# --- what a look tells of the number itself -------------------------------------------------------------


def _as_signed(raw: int) -> int:
    return raw - _ALL - 1 if raw & _SIGN else raw


def spread(
    ranges: Ranges, value: Value, look: Look, known: Range, *, is_near: bool = False
) -> dict[Terms, Range] | None:
    """The ranges once this is known of a look at a value, if that tells more than some of its bits. None if it can't
    be. If `is_near`, an end that is further away than any program is long is left out."""
    if not look.is_high:
        return dict(ranges)
    least, most = ends_of(look)
    low = next_of(look, least if known.least is None else known.least)
    high = last_of(look, most if known.most is None else known.most)
    if low is None or high is None or low > high:
        return None
    found: dict[Terms, Range] | None = dict(ranges)
    if (low, high) != (least, most):
        found = _within(found, value, look, low, high, is_near=is_near)
    for first, last in sorted(known.barred):
        first, last = next_of(look, max(first, least)), last_of(look, min(last, most))
        if found is not None and first is not None and last is not None and first <= last:
            found = _without(found, value, look, first, last)
    return found


def _within(
    ranges: Ranges, value: Value, look: Look, low: int, high: int, *, is_near: bool
) -> dict[Terms, Range] | None:
    """The ranges once a look gives a number between two that it can give."""
    first, last = (low << look.by) & _ALL, (high << look.by & _ALL) + look.rest
    if look.top is None and first < _SIGN <= last:  # on both sides of the numbers with a sign
        found = without(ranges, value, 0, first - 1)
        return found if found is None else without(found, value, last - _ALL, -1)
    least, most = _as_signed(first), _as_signed(last)
    return narrowed(
        ranges, value, None if is_near and least <= -FAR else least, None if is_near and most >= FAR else most
    )


def _without(ranges: Ranges, value: Value, look: Look, low: int, high: int) -> dict[Terms, Range] | None:
    """The ranges once a look gives no number between two."""
    if look.rest & look.rest + 1:  # of what has open bits in between nothing is told
        return dict(ranges)
    first, last = (low << look.by) & _ALL, (high << look.by & _ALL) + look.rest
    is_split = look.top is None and first < _SIGN <= last
    rows = [(first, _SIGN - 1), (_SIGN, last)] if is_split else [(first, last)]
    found: dict[Terms, Range] | None = dict(ranges)
    for start, end in rows:
        found = found if found is None else without(found, value, _as_signed(start), _as_signed(end))
    return found


# --- ends that are too far away -------------------------------------------------------------------------


def opened(was: Ranges, now: Ranges) -> dict[Terms, Ends]:
    """{which of the ranges: its least and its most} of those that are new `now` and further away than any program is
    long. None in the place of any other end."""
    found: dict[Terms, Ends] = {}
    for key, known in now.items():
        if known is (own := was.get(key, _ANY)):
            continue
        least, most = (None if one == other else one for one, other in zip(_far_of(known), own))
        if (least, most) != (None, None):
            found[key] = least, most
    return found


def together(ranges: Ranges, *some: tuple[Ranges, Mapping[Terms, Ends]]) -> dict[Terms, Ends]:
    """The same of ranges that were put together of `some`, each with its own ones: any end is one that was it there."""
    found: dict[Terms, Ends] = {}
    for key in {key for _, far in some for key in far if key in ranges}:
        ways = [(own.get(key, _ANY), far.get(key, (None, None))) for own, far in some]
        ends = [
            end if any(far[at] is not None and own[at] == far[at] for own, far in ways) else None
            for at, end in enumerate(_far_of(ranges[key]))
        ]
        if ends != [None, None]:
            found[key] = ends[0], ends[1]
    return found


def _far_of(known: Range) -> Ends:
    """The ends that are that far away. None in the place of any other."""
    least, most, _ = known
    return None if least is None or least > -FAR else least, None if most is None or most < FAR else most


def nearer(ranges: Ranges, far: Mapping[Terms, Ends]) -> Ranges:
    """The ranges without such ends: of an index they tell no more than none do."""
    if not far:
        return ranges
    found: dict[Terms, Range] = dict(ranges)
    for key, ends in far.items():
        if key in found:
            least, most, barred = found.pop(key)
            known = Range(None if least == ends[0] else least, None if most == ends[1] else most, barred)
            if known != _ANY:
                found[key] = known
    return found
