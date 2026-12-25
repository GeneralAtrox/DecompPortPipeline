"""Which registers of SuperH code hold the same value, and how large a comparison lets it be.

A comparison with a constant says something about the register it names, and only on the way where
the T bit is 0: `cmp/hi` with 3 sets T for 4 and more. So each value has a number, which a copy of
the register shares, and a shift, an extension or a mask of it is known by the value it was made
from. A limit belongs to a value, not to a register, and ends with neither a copy nor a new use.

`cmp/gt` and `cmp/ge` leave negative numbers too, which a mask or an extension makes large: -1 is
within the limit of 3, but `-1 & 15` is 15. So each limit says whether it leaves them.
"""
from __future__ import annotations

from typing import Hashable, Mapping, NamedTuple

from arch.sh_insns import sign_extend

_MEMORY = 16  # beside the registers: a number that changes with each store
_DEEPEST = 6  # steps back to what a value was made from; data read as code may have thousands
_SHIFTS = {0x00: 1, 0x20: 1, 0x08: 2, 0x18: 8, 0x28: 16}  # shll, shal, shll2, shll8, shll16


class Limit(NamedTuple):
    """The value is less than `count`, and also not negative unless `is_signed`."""

    count: int
    is_signed: bool = False


def _wider(one: Limit | None, other: Limit | None) -> Limit | None:
    """What holds of a value that is limited by either of them."""
    if one is None or other is None:
        return None
    return Limit(max(one.count, other.count), one.is_signed or other.is_signed)


def written(word: int) -> int | None:
    """The general register that an instruction changes, as far as it matters for a switch."""
    high, low = word >> 12, word & 15
    if high in (0x8, 0xC):
        return 0 if word >> 8 in (0x84, 0x85, 0xC4, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB) else None
    if high in (0x1, 0xA, 0xB, 0xF):
        return None
    if high == 0:  # `stc`, `sts`, `movt`, a load or `mac.l`; else a store, a jump, `mul.l`, `nop`
        return word >> 8 if low in (2, 10, 12, 13, 14, 15) or word & 0xFF == 0x29 else None
    if high == 2 and low in (0, 1, 2, 7, 8, 12, 14, 15) or high == 3 and low in (0, 2, 3, 5, 6, 7, 13):
        return None  # a store, a comparison, or a product, which `macl` gets
    asks = high == 4 and (low in (10, 14) or word & 0xFF in (0x0B, 0x11, 0x15, 0x1B, 0x2B))
    return None if asks else word >> 8 & 15  # `lds`, `ldc`, `jsr`, `cmp/pz`, `cmp/pl`, `tas.b`, `jmp`


def _is_test(word: int) -> bool:
    """Whether an instruction only asks something, or sets the T bit by itself: `cmp/*`, `tst`, `dt`,
    `tas.b`, `clrt`, `sett` and `fcmp`."""
    high, low = word >> 12, word & 15
    return (
        high == 3 and low in (0, 2, 3, 6, 7) or high == 2 and low in (8, 12) or high == 15 and low in (4, 5)
        or word >> 8 in (0x88, 0xC8, 0xCC) or high == 4 and word & 0xFF in (0x10, 0x11, 0x15, 0x1B)
        or word in (0x0008, 0x0018)
    )  # fmt: skip


def _overwrites_t(word: int) -> bool:
    """Whether arithmetic, a shift or a load of `sr` changes the T bit beside its own result."""
    high, low = word >> 12, word & 15
    return (
        high == 3 and low in (4, 10, 11, 14, 15) or high == 2 and low == 7 or high == 6 and low == 10
        or high == 4 and word & 0xFF in (0x00, 0x01, 0x04, 0x05, 0x07, 0x0E, 0x20, 0x21, 0x24, 0x25)
        or word == 0x0019
    )  # fmt: skip


def _stores(word: int) -> bool:
    high, low = word >> 12, word & 15
    return (
        high == 1 or high == 0 and low in (4, 5, 6) or high == 2 and low in (0, 1, 2, 4, 5, 6)
        or word >> 8 in (0x80, 0x81, 0xC0, 0xC1, 0xC2, 0xCD, 0xCE, 0xCF)
        or high == 4 and (low in (2, 3) or word & 0xFF == 0x1B) or high == 15 and low in (7, 10, 11)
    )  # fmt: skip


def _limit_of(word: int, right: int | None) -> Limit | None:
    """What a comparison with the constant `right` leaves where T is 0. A negative constant limits
    no index: it is no size for `cmp/ge` and `cmp/gt`, and a huge one for `cmp/hs` and `cmp/hi`."""
    if word >> 12 != 3 or word & 15 not in (2, 3, 6, 7) or right is None:
        return None
    count = right + (word & 15 in (6, 7))  # cmp/hs, cmp/ge; cmp/hi, cmp/gt
    return Limit(count, word & 15 in (3, 7)) if right >= 0 and count > 0 else None


class Values:
    """The numbers of what the registers hold at one place, and the limits that hold there."""

    def __init__(self) -> None:
        self._numbers: dict[tuple, int] = {}  # by how a value is made; every copy uses this one
        self._made: list[tuple] = []
        self._held: dict[int, int] = {}
        self._limits: dict[int, Limit] = {}  # by the last comparison with each value
        self._test: tuple[int, Limit] | None = None  # the value and limit that the T bit is about
        self._asked: tuple[int, Limit] | None = None  # the same when a branch last asked for it

    def copy(self) -> Values:
        other = Values()
        other._numbers, other._made = self._numbers, self._made
        other._held, other._limits = dict(self._held), dict(self._limits)
        other._test, other._asked = self._test, self._asked
        return other

    def fresh(self) -> Values:
        """The registers of code that is reached from somewhere unknown, numbered along with these."""
        other = Values()
        other._numbers, other._made = self._numbers, self._made
        return other

    def is_like(self, other: Values) -> bool:
        return (self._held, self._limits, self._test) == (other._held, other._limits, other._test)

    def _number(self, *made: object) -> int:
        if made not in self._numbers:
            self._numbers[made] = len(self._made)
            self._made.append(made)
        return self._numbers[made]

    def of(self, register: int) -> int:
        found = self._held.get(register)
        return self._number("start", register) if found is None else found

    def step(self, pc: int, word: int, right: int | None) -> None:
        """Any instruction but a branch. `right` is the constant in its second register, if any."""
        if _is_test(word):
            limit = _limit_of(word, right)
            self._test = None if limit is None else (self.of(word >> 8 & 15), limit)
        elif _overwrites_t(word):
            self._test = None
        changed, made = written(word), self._result(word)
        if _stores(word):
            self._held[_MEMORY] = self._number("at", pc, _MEMORY)
        if word >> 12 == 6 and word & 15 in (4, 5, 6) or word >> 12 in (0, 4) and word & 15 == 15:
            self._held[word >> 4 & 15] = self._number("at", pc, word >> 4 & 15)  # @Rm+
        if changed is not None:
            self._held[changed] = self._number("at", pc, changed) if made is None else made

    def _result(self, word: int) -> int | None:
        """The number of what an instruction gives, or None if only its place says what it is."""
        high, low, n, m = word >> 12, word & 15, word >> 8 & 15, word >> 4 & 15
        memory = self.of(_MEMORY)
        if high == 6 and low == 3:
            return self.of(m)
        if high == 6 and low > 11:
            return self._number("extend", low, self.of(m))
        if high == 6 and low < 7:
            return self._number("load", low & 3, 0, self.of(m), memory)
        if high == 5:
            return self._number("load", 2, 4 * low, self.of(m), memory)
        if word >> 8 in (0x84, 0x85):
            return self._number("load", n - 4, low << n - 4, self.of(m), memory)
        if high == 0 and low in (12, 13, 14):
            return self._number("load", low - 12, self.of(0), self.of(m), memory, "sum")
        if high == 14:
            return self._number("constant", sign_extend(word, 8))
        if high == 7:
            return self._number("add", word & 0xFF, self.of(n))
        if high == 3 and low in (8, 12) and not (low == 12 and n == m):
            return self._number("sub" if low == 8 else "sum", self.of(n), self.of(m))
        if high == 3 and low == 12:
            return self._number("shift", 1, self.of(n))
        if high == 4 and word & 0xFF in _SHIFTS:
            return self._number("shift", _SHIFTS[word & 0xFF], self.of(n))
        if high == 2 and low == 9:
            return self._number("and", self.of(n), self.of(m))
        if word >> 8 == 0xC9:
            return self._number("and", self.of(0), self._number("constant", word & 0xFF))
        return None

    def call(self, pc: int) -> None:
        """A function may change r0 to r7 and memory, and what was compared before says nothing after."""
        for register in (*range(8), _MEMORY):
            self._held[register] = self._number("at", pc, register)
        self._limits, self._test, self._asked = {}, None, None

    def ask(self) -> None:
        """A branch looks at the T bit, which its delay slot may change before it goes."""
        self._asked = self._test

    def answer(self, is_true: bool) -> None:
        """Go on where the T bit was that. Only 0 limits a value: 1 says that it is as large or
        larger. The last comparison counts, even if one before it left less: a compiler makes the
        table for its own comparison, and not for an `if` around the switch."""
        if self._asked and not is_true:
            value, limit = self._asked
            self._limits[value] = limit

    def meet(
        self, other: Values, pc: int, more: Mapping[int, tuple[int, int]] | None = None
    ) -> dict[int, int]:
        """Keep what also holds in `other`, which comes to `pc` another way. A register that has
        another value there gets a new one, with the wider limit of the two, and so does what the T bit
        is about. `more` has pairs of values, one of each, that are kept elsewhere; the result is the
        value of each pair."""
        pairs: dict[Hashable, tuple[int, int]] = {
            register: (self.of(register), other.of(register))
            for register in sorted({*self._held, *other._held})
        }
        pairs |= {("more", key): pair for key, pair in (more or {}).items()}
        if self._test and other._test:
            pairs["test"] = self._test[0], other._test[0]
        both = self._limits.keys() & other._limits.keys()
        limits = {value: _wider(self._limits[value], other._limits[value]) for value in both}
        numbers, first = {}, {}
        for place, (mine, theirs) in pairs.items():
            numbers[place] = mine
            if mine != theirs:  # copies of one value stay copies: the first place names them all
                name = first.setdefault((mine, theirs), place)
                numbers[place] = met = self._number("met", pc, name)
                limits[met] = _wider(self._limit(mine), other._limit(theirs))
        self._limits = {value: limit for value, limit in limits.items() if limit}
        asked = _wider(self._test[1], other._test[1]) if self._test and other._test else None
        self._test = (numbers["test"], asked) if asked else None
        self._held = {place: number for place, number in numbers.items() if isinstance(place, int)}
        return {place[1]: number for place, number in numbers.items() if isinstance(place, tuple)}

    def _limit(self, value: int, deepest: int = _DEEPEST) -> Limit | None:
        """The limit of a value by a comparison with it, or else by what it was made from."""
        if value in self._limits:
            return self._limits[value]
        how, *made = self._made[value]
        if not deepest or how not in ("shift", "extend", "and"):
            return None
        if how == "and":
            masks = [self._made[source][1] for source in made if self._made[source][0] == "constant"]
            if masks := [mask for mask in masks if mask >= 0]:
                return Limit(min(masks) + 1)
            limits = [self._limit(source, deepest - 1) for source in made]
            return min((limit for limit in limits if limit and not limit.is_signed), default=None)
        limit = self._limit(made[1], deepest - 1)
        if limit is None or limit.is_signed:
            return None
        if how == "shift":
            highest = limit.count - 1 << made[0]
            return Limit(highest + 1) if highest < 1 << 32 else None
        # `exts.b` and `exts.w` make the upper half of what they read negative.
        most = {0xE: 1 << 7, 0xF: 1 << 15}.get(made[0], limit.count)
        return limit if limit.count <= most else None

    def entries(self, index: int, width: int) -> int | None:
        """How many entries of `width` bytes the value `index`, added to a table's address, can
        reach by the limit on it or on what it was made from. A limit that leaves negative numbers
        is only one for the number of the entry itself, which no compiler lets be negative."""
        value, factor = index, 1
        while value not in self._limits and self._made[value][0] == "shift":
            _, places, value = self._made[value]
            factor <<= places
        limit = self._limit(value)
        if limit is None or limit.is_signed and factor != width:
            return None
        return (limit.count - 1) * factor // width + 1
