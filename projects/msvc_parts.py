"""What is told of a value by how few bits an instruction takes or leaves of it: a mask, a shift, a division, a `char` or
a `short`.

The low bytes of a value are one of their own, taken as a number with a sign: that is how `cmp ax, 5` asks for a `short`
that `movsx` loads later on. It hangs on nothing but the value, wherever that is held by then.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from itertools import product
from operator import and_, or_, xor

from projects.msvc_state import State, is_frame
from projects.msvc_values import COUNT, START, Range, Symbol, Terms, Value, least_of, most_of, told_of, unknown

_MIXED = {"and": and_, "or": or_, "xor": xor}
_FEW = 256  # pairs of numbers, which are then gone through
# {(bytes ahead of it, its own): what a part of a value is called}
_PART = {
    (0, 1): "low1", (0, 2): "low2", (1, 1): "byte1", (2, 1): "byte2", (3, 1): "byte3", (1, 2): "mid2", (2, 2): "high2",
}  # fmt: skip
_LEAST, _MOST, _ALL = -(1 << 31), (1 << 31) - 1, 1 << 32
# Bytes, which no program is long: an end that is further away than that tells no more than none does.
FAR = 1 << 27


def whole_of(symbol: Symbol) -> Symbol | None:
    """The unknown that another one is some bytes of. None if it is none."""
    is_part = isinstance(symbol[2], tuple) and symbol[2][0] in _PART.values()
    return symbol[2][1] if is_part else None


def wholes_of(value: Value | None) -> set[Symbol]:
    """The unknowns that a value is made of some bytes of."""
    found = (whole_of(symbol) for symbol, _ in value.terms) if value else ()
    return {symbol for symbol in found if symbol is not None}


def signed(number: int, size: int) -> int:
    """The low bytes of a number, as one with a sign."""
    half = 1 << 8 * size - 1
    return (number + half) % (2 * half) - half


def signed_range(size: int) -> Range:
    return Range(-(1 << 8 * size - 1), (1 << 8 * size - 1) - 1)


def mixed(name: str, one: tuple[int, int], other: tuple[int, int]) -> Range | None:
    """The ends of what `and`, `or` or `xor` makes of two numbers with these. None if it may be any."""
    if (one[1] - one[0] + 1) * (other[1] - other[0] + 1) <= _FEW:
        made = [_MIXED[name](*pair) for pair in product(*(range(least, most + 1) for least, most in (one, other)))]
        return Range(min(made), max(made))
    if name == "and" and (tops := [most for least, most in (one, other) if least >= 0]):
        return Range(0, min(tops))
    if name == "or" and (below := [least for least, most in (one, other) if most < 0]):
        return Range(max(below), -1)
    ends = (*one, *other)
    bound = 1 << max((end if end >= 0 else ~end).bit_length() for end in ends)  # of bits that are not the sign's
    if bound <= _MOST:
        return Range(-bound if min(ends) < 0 else 0, bound - 1)
    # What is not below 0 has no bits but those of the mask.
    tops = [least & _MOST for least, most in (one, other) if least == most and least & _MOST < FAR]
    return Range(None, min(tops)) if name == "and" and tops else None


def _told(ends: Collection[int]) -> Range | None:
    """The ends of what an instruction makes of numbers that are told. None if it may wrap."""
    least, most = min(ends), max(ends)
    return Range(least, most) if _LEAST < least and most < _MOST else None


def _is_told(*some: tuple[int, int]) -> bool:
    """Whether both ends of each are more than those of any number of 32 bits."""
    return all(_LEAST < least and most < _MOST for least, most in some)


def carried(name: str, one: tuple[int, int], other: tuple[int, int]) -> Range | None:
    """The same of `adc` and `sbb`, with a carry or without."""
    if name == "adc":
        return _told((one[0] + other[0], one[1] + other[1] + 1))
    return _told((one[0] - other[1] - 1, one[1] - other[0]))


def multiplied(one: tuple[int, int], other: tuple[int, int], *, is_same: bool) -> Range | None:
    """The same of a product, or of a square if `is_same`."""
    if not _is_told(one, other):
        return None
    ends = [first * second for first, second in (zip(one, one) if is_same else product(one, other))]
    return _told([*ends, 0] if is_same and one[0] < 0 < one[1] else ends)


def halves(name: str, one: tuple[int, int], other: tuple[int, int]) -> dict[str, Range]:
    """{register: the ends of what a product of 64 bits leaves there}. `mul` takes both for numbers without a sign."""
    if not _is_told(one, other):
        return {}
    if name == "mul":
        one, other = (
            ends if ends[0] >= 0 else (ends[0] + _ALL, ends[1] + _ALL) if ends[1] < 0 else (0, _ALL - 1)
            for ends in (one, other)
        )
    ends = [first * second for first, second in product(one, other)]
    found = {"eax": _told(ends), "edx": _told([end >> 32 for end in ends])}
    return {register: known for register, known in found.items() if known is not None}


def shifted(name: str, one: tuple[int, int], by: tuple[int, int]) -> Range | None:
    """The same of a shift by a number that is not told itself, of which only 5 bits count."""
    by = by if 0 <= by[0] and by[1] < 32 else (0, 31)
    if name == "shr" and one[0] < 0:
        return Range(0, (_ALL - 1) >> by[0]) if by[0] else None
    if not _is_told(one) and (name != "sar" or _MOST >> by[0] >= FAR):
        return None
    return _told([end << each if name == "shl" else end >> each for end, each in product(one, by)])


def _of_both(which: Callable[[int, int], int], one: int | None, other: int | None) -> int | None:
    return None if one is None or other is None else which(one, other)


class Parts:
    def __init__(self) -> None:
        self._lookups: dict[Symbol, tuple[int, Value]] = {}  # {what a table of bytes gave: (it, the index)}
        self._masks: set[Symbol] = set()  # what is 0 or -1, as a comparison tells without a jump
        self.chosen: dict[Symbol, Value] = {}  # {what is 0 or a value, by such a mask: that value}
        self.small: dict[Symbol, int] = {}  # {what has fewer bits than a register and is never below 0: its most}
        self.signed: dict[Symbol, Range] = {}  # the same of what may be below 0, or has only one end
        self._wide: set[Symbol] = set()  # what had more bits than that whenever its instruction was gone through
        # {what was only written in part: (bytes ahead of that part, its own, what it is)}
        self._written: dict[Symbol, tuple[int, int, Value]] = {}
        self._signs: dict[Symbol, Value] = {}  # {what `cdq` made: the value whose sign that is}
        self.forgotten: set[Symbol] = set()  # what the stack was known to hold, but nobody knows any more
        # What had its upper bytes asked for, or some compared, or only some written: what that tells of the whole is not
        # followed.
        self.split: set[Symbol] = set()
        # {what the stack held behind a call or a write that may have changed it: what that was before, on any way}
        self.shared_with: dict[Symbol, set[Value]] = {}

    def _forget_all(self) -> None:
        """Before the function is gone through anew: what was told of a value then does not hold for it now."""
        for known in (
            self._lookups, self._masks, self.chosen, self.small, self.signed, self._wide, self._written, self._signs,
            self.forgotten, self.split, self.shared_with,
        ):  # fmt: skip
            known.clear()

    def _bits_of(self, symbol: Symbol) -> Range | None:
        if symbol in self._masks:
            return Range(-1, 0)
        return Range(0, self.small[symbol]) if symbol in self.small else self.signed.get(symbol)

    def with_bits(self, ranges: Mapping[Terms, Range], terms: Terms | None = None) -> dict[Terms, Range]:
        """The ranges with the ends of each unknown that has fewer bits than a register, or only of some."""
        found = dict(ranges)
        for symbol in {**self.small, **self.signed, **dict.fromkeys(self._masks)} if terms is None else dict(terms):
            key = ((symbol, 1),)
            if (known := self._bits_of(symbol)) is not None:
                found |= told_of({key: found.get(key, Range())}, key, known) or {}
        return found

    def _ends_of(self, value: Value | None, state: State) -> tuple[int, int]:
        """The least and the most of a value, which are those of 32 bits if nothing else is told."""
        if value is None or value.base:
            return _LEAST, _MOST
        ranges = self.with_bits(state.ranges, value.terms)
        least, most = least_of(ranges, value), most_of(ranges, value)
        least, most = _LEAST if least is None else least, _MOST if most is None else most
        # Where no way leads, comparisons contradict each other: nothing is told there.
        return (least, most) if least <= most else (_LEAST, _MOST)

    def low(self, value: Value | None, size: int, state: State) -> Value | None:
        """The low bytes of a value as a number with a sign. None if there is no name for them."""
        if value is None or value.base:
            return None
        if not value.terms:
            return Value(signed(value.const, size))
        (least, most), ends = self._ends_of(value, state), signed_range(size)
        if ends.least <= least and most <= ends.most:
            return value
        symbol = value.terms[0][0]
        if value == unknown(symbol):
            return self._part(symbol, 0, size, state)
        # The low bytes of a sum are the sum of the low bytes, as long as that does not wrap.
        found: Value | None = Value(signed(value.const, size))
        for symbol, factor in value.terms:
            own = self._part(symbol, 0, size, state)
            scaled = own and own.times(factor)
            found = found and scaled and found.plus(scaled)
        least, most = self._ends_of(found, state)
        return found if ends.least <= least and most <= ends.most else None

    def part(self, value: Value | None, at: int, size: int, state: State) -> Value | None:
        """The same of the bytes that stand so many behind the first."""
        if not at or value is None or value.base:
            return None if at else self.low(value, size, state)
        self.split |= {symbol for symbol, _ in value.terms}
        least, most = (end >> 8 * at for end in self._ends_of(value, state))
        if least == most or not value.terms:
            return Value(signed(value.const >> 8 * at if not value.terms else least, size))
        symbol = value.terms[0][0]
        return self._part(symbol, at, size, state) if value == unknown(symbol) else None

    def _part(self, symbol: Symbol, at: int, size: int, state: State) -> Value | None:
        """Some bytes of an unknown, by the name that they have wherever they are asked for."""
        if symbol[0] in (START, COUNT) or is_frame(unknown(symbol)):
            return None
        if symbol in self._written:
            ahead, own, value = self._written[symbol]
            if ahead <= at and at + size <= ahead + own:
                return self.part(value, at - ahead, size, state)
        if (inner := whole_of(symbol)) is not None:
            ahead, own = next(where for where, name in _PART.items() if name == symbol[2][0])
            return self._part(inner, ahead + at, size, state) if at + size <= own else None
        found = "made", symbol[1], (_PART[at, size], symbol)
        self.signed[found] = signed_range(size)
        return unknown(found)

    def _note(
        self, made: Symbol, lookup: tuple[int, Value] | None, chosen: Value | None, bits: Range | None,
        low: tuple[int, Value] | None = None, at: int = 0,
    ) -> None:
        """Keeps what is told of a value that an instruction makes. The same one is gone through again once more
        ways lead to it: what it no longer tells is not known of it, and its ends are those of all times. `low` are the
        bytes of it that the instruction writes: (how many, what they are), and `at` how many stand ahead of them."""
        for known, own in (self._lookups, lookup), (self.chosen, chosen):
            known.pop(made, None)
            if own is not None:
                known[made] = own
        self._written.pop(made, None)
        if low is not None:
            self._written[made] = (at, *low)
        was = self._bits_of(made)
        self.small.pop(made, None)
        self.signed.pop(made, None)
        if bits is not None and was is not None:
            bits = Range(_of_both(min, bits.least, was.least), _of_both(max, bits.most, was.most))
        if bits is None or bits == Range():
            self._wide.add(made)
        elif made not in self._wide:
            if bits.least is None or bits.least < 0 or bits.most is None:
                self.signed[made] = bits
            else:
                self.small[made] = bits.most
