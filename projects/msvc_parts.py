"""What is told of a value by how few bits an instruction takes or leaves of it: a mask, a shift, a division, a `char` or
a `short`.

The low bytes of a value are one of their own, taken as a number with a sign: that is how `cmp ax, 5` asks for a `short`
that `movsx` loads later on. It hangs on nothing but the value, wherever that is held by then.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from functools import lru_cache

from projects.msvc_looks import FAR, Look, ends_of, in_common, nearer, number_of, over, part_look, spread
from projects.msvc_ranges import LEAST, MOST
from projects.msvc_state import State, is_frame
from projects.msvc_values import (
    COUNT, START, Range, Symbol, Terms, Value, learned, least_of, most_of, told_of, unknown,
)  # fmt: skip

# {(bytes ahead of it, its own): what a part of a value is called}
_PART = {
    (0, 1): "low1", (0, 2): "low2", (1, 1): "byte1", (2, 1): "byte2", (3, 1): "byte3", (1, 2): "mid2", (2, 2): "high2",
}  # fmt: skip
_LOOK_OF = {name: part_look(*where) for where, name in _PART.items()}
_LOOK = "look"  # what any other bits are called
Bits = Mapping[Symbol, tuple[Symbol, Look]]
_NONE: Bits = {}
# What is told of the ends of a value: once as an index is judged by it, and once exactly, see `msvc_ranges`.
Told = tuple["Range | None", "Range | None"]
UNTOLD: Told = (None, None)


def look_of(symbol: Symbol) -> tuple[Symbol, Look] | None:
    """(the unknown that another one is some bits of, which). None if it is none."""
    if isinstance(symbol[2], tuple):
        if symbol[2][0] == _LOOK:
            return symbol[2][1], symbol[2][2]
        if symbol[2][0] in _LOOK_OF:
            return symbol[2][1], _LOOK_OF[symbol[2][0]]
    return None


def whole_of(symbol: Symbol) -> Symbol | None:
    """The unknown that another one is some bits of. None if it is none."""
    found = look_of(symbol)
    return found[0] if found else None


@lru_cache(maxsize=1 << 14)
def _moved(symbol: Symbol, look: Look) -> Value:
    """An unknown with what a look adds to it."""
    return Value(look.more).plus(unknown(symbol).times(look.way))


def signed(number: int, size: int) -> int:
    """The low bytes of a number, as one with a sign."""
    half = 1 << 8 * size - 1
    return (number + half) % (2 * half) - half


def signed_range(size: int) -> Range:
    return Range(-(1 << 8 * size - 1), (1 << 8 * size - 1) - 1)


def _either(one: Range | None, other: Range | None) -> Range | None:
    """The ends of what may have those of either. None if it may be any."""
    if one is None or other is None:
        return None
    found = Range(_of_both(min, one.least, other.least), _of_both(max, one.most, other.most))
    return None if found == Range() else found


def _of_both(which: Callable[[int, int], int], one: int | None, other: int | None) -> int | None:
    return None if one is None or other is None else which(one, other)


class Parts:
    def __init__(self) -> None:
        self._lookups: dict[Symbol, tuple[int, Value]] = {}  # {what a table of bytes gave: (it, the index)}
        self._masks: set[Symbol] = set()  # what is 0 or -1, as a comparison tells without a jump
        self.chosen: dict[Symbol, Value] = {}  # {what is 0 or a value, by such a mask: that value}
        self.small: dict[Symbol, int] = {}  # {what has fewer bits than a register and is never below 0: its most}
        self.signed: dict[Symbol, Range] = {}  # the same of what may be below 0, or has only one end
        self.exact: dict[Symbol, Range] = {}  # and the same of all, with ends that no index is judged by
        # What had more bits than that whenever its instruction was gone through, as an index is judged and exactly.
        self._wide: tuple[set[Symbol], set[Symbol]] = (set(), set())
        # {what was only written in part: (bytes ahead of that part, its own, what it is)}
        self._written: dict[Symbol, tuple[int, int, Value]] = {}
        self._signs: dict[Symbol, Value] = {}  # {what `cdq` made: the value whose sign that is}
        self.forgotten: set[Symbol] = set()  # what the stack was known to hold, but nobody knows any more
        # What was asked for together with bytes of what stands beside it: what that tells of either is not followed.
        self.split: set[Symbol] = set()
        # {what the stack held behind a call or a write that may have changed it: what that was before, on any way}
        self.shared_with: dict[Symbol, set[Value]] = {}

    def _forget_all(self) -> None:
        """Before the function is gone through anew: what was told of a value then does not hold for it now."""
        for known in (
            self._lookups, self._masks, self.chosen, self.small, self.signed, self.exact, *self._wide, self._written,
            self._signs, self.forgotten, self.split, self.shared_with,
        ):  # fmt: skip
            known.clear()

    def bits_of(self, symbol: Symbol, *, is_near: bool = False) -> Range | None:
        """The ends of an unknown by how few bits it has. `is_near`: as an index is judged by them."""
        if symbol in self._masks:
            return Range(-1, 0)
        if not is_near:
            return self.exact.get(symbol)
        return Range(0, self.small[symbol]) if symbol in self.small else self.signed.get(symbol)

    def with_bits(
        self, ranges: Mapping[Terms, Range], terms: Terms | None = None, *, is_near: bool = False
    ) -> dict[Terms, Range]:
        """The ranges with the ends of each unknown that has fewer bits than a register, or only of some."""
        found = dict(ranges)
        every = {**(self.small if is_near else {}), **(self.signed if is_near else self.exact)}
        for symbol in {**every, **dict.fromkeys(self._masks)} if terms is None else dict(terms):
            key = ((symbol, 1),)
            if (known := self.bits_of(symbol, is_near=is_near)) is not None:
                found |= told_of({key: found.get(key, Range())}, key, known) or {}
        return found

    def _ends_of(self, value: Value | None, state: State, *, is_near: bool = False) -> tuple[int, int]:
        """The least and the most of a value, which are those of 32 bits if nothing else is told."""
        if value is None or value.base:
            return LEAST, MOST
        ranges = nearer(state.ranges, state.far) if is_near else state.ranges
        ranges = self.with_bits(ranges, value.terms, is_near=is_near)
        least, most = least_of(ranges, value), most_of(ranges, value)
        least, most = LEAST if least is None else least, MOST if most is None else most
        # Where no way leads, comparisons contradict each other: nothing is told there.
        return (least, most) if least <= most else (LEAST, MOST)

    def low(self, value: Value | None, size: int, state: State) -> Value | None:
        """The low bytes of a value as a number with a sign. None if there is no name for them."""
        if value is None or value.base:
            return None
        if not value.terms:
            return Value(signed(value.const, size))
        (least, most), ends = self._ends_of(value, state), signed_range(size)
        if ends.least <= least and most <= ends.most:
            return value
        look = part_look(0, size)
        if value == unknown(value.terms[0][0]):
            return self.looked(value, look, state.bits)
        # The low bytes of a sum are the sum of the low bytes, as long as that does not wrap.
        found: Value | None = Value(signed(value.const, size))
        for symbol, factor in value.terms:
            own = self.looked(unknown(symbol), look, state.bits)
            scaled = own and own.times(factor)
            found = found and scaled and found.plus(scaled)
        least, most = self._ends_of(found, state)
        return found if found and ends.least <= least and most <= ends.most else self.looked(value, look, state.bits)

    def part(self, value: Value | None, at: int, size: int, state: State) -> Value | None:
        """The same of the bytes that stand so many behind the first."""
        if not at or value is None or value.base:
            return None if at else self.low(value, size, state)
        least, most = (end >> 8 * at for end in self._ends_of(value, state))
        if least == most or not value.terms:
            return Value(signed(value.const >> 8 * at if not value.terms else least, size))
        return self.looked(value, part_look(at, size), state.bits)

    def looked(self, value: Value | None, look: Look, bits: Bits = _NONE) -> Value | None:
        """Some bits of a value, by the name that they have wherever they are asked for. None if there is none."""
        if value is None or value.base or look == Look():
            return None if value is None or value.base else value
        if not value.terms:
            return Value(number_of(look, value.const))
        (symbol, factor), *others = value.terms
        by = abs(factor).bit_length() - 1
        if others or abs(factor) != 1 << by or value.const & abs(factor) - 1 or look.by < by:
            return None
        look = Look(look.mask >> by, look.by - by, look.top, value.const >> by & (1 << 32) - 1, 1 if factor > 0 else -1)
        while (inner := look_of(symbol) or bits.get(symbol)) and (whole := over(look, inner[1])):
            symbol, look = inner[0], whole
        if symbol in self._written and not look.more and look.way > 0:
            ahead, own, known = self._written[symbol]
            if not look.mask & ~part_look(ahead, own).mask and look.by >= 8 * ahead:
                look = Look(look.mask >> 8 * ahead, look.by - 8 * ahead, look.top)
                return known if look == part_look(0, own) else self.looked(known, look, bits)
        if symbol[0] in (START, COUNT) or is_frame(unknown(symbol)):
            return None
        return unknown(self._named(symbol, look)) if look.mask else Value()

    def _named(self, symbol: Symbol, look: Look) -> Symbol:
        name = next((name for name, one in _LOOK_OF.items() if one == look), None)
        found = "made", symbol[1], (name, symbol) if name else (_LOOK, symbol, look)
        least, most = ends_of(look)
        self.exact[found] = Range(least, most)
        if name or -FAR < least and most < FAR:
            self.signed[found] = Range(least, most)
        return found

    def spread(
        self, ranges: Mapping[Terms, Range], bits: Bits, *, is_near: bool = False
    ) -> dict[Terms, Range] | None:
        """The ranges once all that is told of some bits of an unknown is told of whatever else has them. None if that
        can't be. `is_near` as in `msvc_looks`."""
        found: dict[Terms, Range] | None = dict(ranges)
        for made, (root, look) in bits.items():
            if (known := ranges.get(((made, 1),))) is None or found is None:
                continue
            if name := self.looked(_moved(root, look), look._replace(more=0, way=1)):
                found = learned(found, name, known)
        for key, known in list(found.items()) if found is not None else ():
            if len(key) > 1 or key[0][1] != 1 or (seen := look_of(key[0][0])) is None:
                continue
            root, look = seen
            plain = look._replace(more=0, way=1)
            found = found if found is None else spread(found, _moved(root, look), plain, known, is_near=is_near)
            for made, (other, own) in bits.items() if found is not None else ():
                is_in = other == root and own[3:] == look[3:] and not look.mask & ~own.mask and look.by >= own.by
                if is_in and found is not None:
                    inner = Look(look.mask >> own.by, look.by - own.by, look.top)
                    name = unknown(made) if look == own else self.looked(unknown(made), inner)
                    found = learned(found, name, known) if name else found
                elif other == root and found is not None and (told := in_common(look, known, own)):
                    name = self.looked(unknown(made), told[0])
                    found = learned(found, name, told[1]) if name else found
        return found

    def _note(
        self, made: Symbol, lookup: tuple[int, Value] | None, chosen: Value | None, bits: Told,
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
        was = [self.bits_of(made, is_near=is_near) for is_near in (True, False)]
        self.small.pop(made, None)
        self.signed.pop(made, None)
        self.exact.pop(made, None)
        near, exact = (own if before is None else _either(own, before) for own, before in zip(bits, was))
        for own, wide in zip((near, exact), self._wide):
            if own is None or own == Range():
                wide.add(made)
        if exact is not None and made not in self._wide[1]:
            self.exact[made] = exact
        if near is not None and made not in self._wide[0]:
            if near.least is None or near.least < 0 or near.most is None:
                self.signed[made] = near
            else:
                self.small[made] = near.most
