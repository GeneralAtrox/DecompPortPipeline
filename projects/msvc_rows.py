"""The rows of numbers that the low bits of a value may be in, whatever its other bits are: what a write above these
bits leaves of all that was told of the value. `k` that is 9 or 0x10009 has 9 in its lower half on either way.
"""
from __future__ import annotations

from collections.abc import Iterable

import capstone

from projects.msvc_looks import Look, numbers_of_few
from projects.msvc_operands import Operands
from projects.msvc_parts import look_of
from projects.msvc_ranges import LEAST, MOST
from projects.msvc_state import State
from projects.msvc_values import Range, Symbol, Value

Rows = list[tuple[int, int]]  # (first, last) of each, in their order and apart from each other
_MOST_ROWS = 64
_FEW = 16  # numbers in a row, which are then gone through


def rows_in(known: Range | None) -> Rows:
    """All numbers of 32 bits that something may be of which this is known."""
    if known is None:
        return [(LEAST, MOST)]
    at, last = LEAST if known.least is None else known.least, MOST if known.most is None else known.most
    found = []
    for first, end in sorted(known.barred):
        if at < first <= last:
            found.append((at, first - 1))
        at = max(at, end + 1)
    return found + ([(at, last)] if at <= last else [])


def range_of(rows: Rows) -> Range:
    """The same as ends, and what is barred in between."""
    gaps = ((one[1] + 1, other[0] - 1) for one, other in zip(rows, rows[1:]))
    return Range(rows[0][0], rows[-1][1], frozenset(gaps))


def joined_rows(rows: Iterable[tuple[int, int]]) -> Rows:
    """Rows in their order, with one in the place of those that touch. Of too many only the ends are left."""
    found: Rows = []
    for first, last in sorted(rows):
        if found and first <= found[-1][1] + 1:
            found[-1] = found[-1][0], max(found[-1][1], last)
        else:
            found.append((first, last))
    return found if len(found) <= _MOST_ROWS else [(found[0][0], found[-1][1])]


def low_of(rows: Iterable[tuple[int, int]], by: int) -> Rows:
    """What the lowest bits, `by` so many, of numbers in these rows are, as numbers without a sign."""
    size, found = 1 << by, []
    for first, last in rows:
        if last - first >= size - 1:
            return [(0, size - 1)]
        start = first % size
        end = start + last - first
        found += [(start, end)] if end < size else [(start, size - 1), (0, end - size)]
    return joined_rows(found)


def in_both(one: Rows, other: Rows) -> Rows:
    """What is in both. Where that is nothing no way leads, and the first one is as good as any."""
    found = [(max(a, c), min(b, d)) for a, b in one for c, d in other if max(a, c) <= min(b, d)]
    return joined_rows(found) or one


def _times(rows: Rows, factor: int, by: int) -> Rows:
    """What the lowest bits of a multiple are. Of as many as it is moved up by all are 0, and so many of the topmost
    ones of what is multiplied don't count."""
    up = (factor & -factor).bit_length() - 1
    if up >= by:
        return [(0, 0)]
    found = []
    for first, last in low_of(rows, by - up):
        if last - first < _FEW:
            found += [(one * factor,) * 2 for one in range(first, last + 1)]
        else:
            found.append((min(first * factor, last * factor), max(first * factor, last * factor)))
    return low_of(found, by)


class LowRows(Operands):
    def _bits_set(self, one: capstone.CsInsn, was: Value | None, state: State, at: int = 0) -> Value | None:
        """What an `or` with a number makes of a value whose bits were all 0 there: their sum. `at` is how many bytes
        of the value stand ahead of those that it is done to."""
        if one.mnemonic != "or" or was is None or was.base or not was.terms or not self.is_number(one, one.operands[1]):
            return None
        number = one.operands[1].imm % 256 ** one.operands[0].size << 8 * at
        first = min(factor & -factor for _, factor in was.terms)  # below this one all bits of the unknowns are 0
        some = -first
        (symbol, factor), *others = was.terms
        seen = look_of(symbol) or state.bits.get(symbol)
        if seen and not others and factor == first and seen[1].top is None and seen[1][3:] == (0, 1):
            some = (seen[1].mask >> seen[1].by) * factor  # and so are those that a mask has left out
        is_free = not some & was.const and not (some | was.const) & number
        return was.plus(Value(number)) if is_free and number <= MOST else None

    def _low_rows(self, value: Value, by: int, state: State) -> Rows:
        """What the lowest bits of a value may be: by its own ends, by what is told of all its unknowns together, and
        by what is told of each."""
        found = low_of([self._ends_of(value, state)], by)
        way = -1 if value.terms and value.terms[0][1] < 0 else 1
        whole = state.ranges.get(tuple((symbol, own * way) for symbol, own in value.terms))
        if whole is not None:
            rows = [(first, last) if way > 0 else (-last, -first) for first, last in rows_in(whole)]
            found = in_both(found, low_of([(first + value.const, last + value.const) for first, last in rows], by))
        total = low_of([(value.const, value.const)], by)
        for symbol, factor in value.terms:
            own = _times(self._low_of_one(symbol, by, state), factor, by)
            total = low_of([(a + c, b + d) for a, b in total for c, d in own], by)
        return in_both(found, total)

    def _low_ahead(self, value: Value, by: int, state: State) -> tuple[tuple[int, Range], ...]:
        """(how many of the lowest bits, what these are) of a value, as far as it is told: of the first `by`, and of those
        below the bits that anything in it is moved up to. Ends that only what nobody knows makes are none."""
        up = {(factor & -factor).bit_length() - 1 for _, factor in value.terms}
        some = [(each, range_of(self._low_rows(value, each, state))) for each in sorted({by, *up})
                if 0 < each <= by and not self._is_open(value, each, state)]  # fmt: skip
        return tuple((each, known) for each, known in some if known != Range(0, (1 << each) - 1))

    def _is_open(self, value: Value, by: int, state: State) -> bool:
        """Whether nothing is known of anything, or of a byte of it, that these bits of a value hang on."""
        for symbol, factor in value.terms:
            up = (factor & -factor).bit_length() - 1
            told = {one for at, size, _ in self.written_in(symbol) for one in range(at, at + size)}
            if up < by and (told and not told >= {*range(-(-(by - up) // 8))} or (
                self._low_of_one(symbol, by - up, state) == [(0, (1 << by - up) - 1)]
            )):  # fmt: skip
                return True
        return False

    def _low_of_parts(self, symbol: Symbol, by: int, state: State) -> Rows:
        """The same of what was only written in part, by all that is known of what was written there."""
        found, done = [(0, 0)], 0  # of so many bits
        for at, size, value in sorted(self.written_in(symbol), key=lambda one: one[0]):
            if 8 * at >= by:
                break
            if 8 * at > done:  # any bytes may be between them
                found = [(0, found[-1][1] + (1 << 8 * at) - (1 << done))]
            bits = min(8 * size, by - 8 * at)
            rows, first, last = self._low_rows(value, bits, state), found[0][0], found[-1][1]
            is_one = rows[0] == rows[-1] and rows[0][0] == rows[0][1]
            found = [(a + (c << 8 * at), b + (c << 8 * at)) for a, b in found for c, _ in rows] if is_one else [
                ((a << 8 * at) + first, (b << 8 * at) + last) for a, b in rows
            ]  # fmt: skip
            done = 8 * at + bits
        return joined_rows(found) if done == by else joined_rows([(found[0][0], found[-1][1] + (1 << by) - (1 << done))])

    def _low_of_one(self, symbol: Symbol, by: int, state: State) -> Rows:
        """The same of an unknown: by what is known of it, by the only bits that it has, or as it is 0 or a number."""
        rows = in_both(rows_in(state.ranges.get(((symbol, 1),))), rows_in(self.bits_of(symbol)))
        chosen = self.chosen.get(symbol)
        if chosen is not None and not chosen.terms and not chosen.base:
            rows = in_both(rows, joined_rows([(0, 0), (chosen.const, chosen.const)]))
        look = (look_of(symbol) or state.bits.get(symbol) or (symbol, Look()))[1]
        if (numbers := numbers_of_few(look)) is not None:
            rows = in_both(rows, joined_rows((one, one) for one in numbers))
        found = in_both(low_of(rows, by), self._low_of_parts(symbol, by, state))
        if look.top is None or look.top >= by - 1:  # the bits that are always 0
            some = look.mask >> look.by & (1 << by) - 1
            found = in_both(found, [(0, some)]) if some else [(0, 0)]
        for key, known in state.ranges.items():
            seen = look_of(key[0][0]) if len(key) == 1 and key[0][1] == 1 else None
            if seen and seen[0] == symbol and not seen[1].by and seen[1][3:] == (0, 1):
                mask = seen[1].mask
                if not mask & mask + 1 and mask >> by - 1:  # all of the lowest bits, and maybe more
                    found = in_both(found, low_of(rows_in(known), by))
        return found
