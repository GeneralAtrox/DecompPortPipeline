"""Where a PowerPC function's jumps through a register lead: the jump tables of its `switch`es.

A table is only taken as read where the code shows all of it: how its address is made, what bounds
the index that it is read with, and entries that each lead into the function. Anything else is None,
and what cannot be read must refuse the function: the blocks behind such a jump would be missing
unseen.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace

from modes.mode_c.jump_ranges import Span, State, Step, Targets, follow, number, whole

# The bytes at an address, or None where nothing is known to be.
Read = Callable[[int, int], bytes | None]
MAX_ENTRIES = 1024
_VOLATILE = (0, *range(3, 13))
_MASK = 0xFFFFFFFF
_LR, _CTR = "lr", "ctr"
_BY_D = frozenset({7, 8, 12, 13, 14, 15, 32, 33, 34, 35, 40, 41, 42, 43})  # these write rD
_BY_A = frozenset({
    20, 21, 23, *range(24, 30), 33, 35, 37, 39, 41, 43, 45, 49, 51, 53, 55, 57, 61,
})  # fmt: skip
# Of opcode 31: what writes rD alone, rA alone, and no register. The others are taken to write both.
_EXTENDED_D = frozenset({8, 10, 11, 19, 23, 40, 75, 87, 104, 136, 138, 200, 202, 232, 234, 235, 266, 279,
                         339, 343, 459, 491})  # fmt: skip
_EXTENDED_A = frozenset({24, 26, 28, 60, 124, 284, 316, 412, 444, 476, 536, 792, 824, 922, 954})
_OVERFLOW = 512  # added to the code of an instruction that also notes an overflow
_EXTENDED_NONE = frozenset({0, 32, 151, 215, 407, 467})
_NARROW = {34: 1, 40: 2, (31, 87): 1, (31, 279): 2}  # loads of fewer than four bytes, without a sign


def entries(read: Read, table: int, index: Span | None, size: int, order: str, is_signed: bool) -> list[int] | None:
    """The numbers of a table at the places that its index can have."""
    if index is None or not 0 <= index.most - index.least < MAX_ENTRIES:
        return None
    length = (index.most - index.least + 1) * size
    data = read(table + index.least * size, length)
    if data is None or len(data) != length:
        return None
    return [int.from_bytes(data[at : at + size], order, signed=is_signed) for at in range(0, len(data), size)]


def within(targets: Sequence[int] | None, places: frozenset[int] | range) -> Targets:
    """The targets without repeats, or None unless each is the start of an instruction here."""
    if not targets or not all(target in places for target in targets):
        return None
    return tuple(dict.fromkeys(targets))


@dataclass(frozen=True)
class _Value:
    """The address `at`; with an `index`, any that lies so many bytes behind it; as an `entry`, the
    word that such an address leads to."""

    at: int
    index: Span | None = None
    is_entry: bool = False


def _near(word: int) -> int:
    return (word & 0xFFFF ^ 0x8000) - 0x8000


class _Machine:
    def __init__(self, read: Read, inside: range, words: Sequence[int]) -> None:
        self.read, self.inside, self.words = read, inside, words

    # --- values ---

    @staticmethod
    def _sum(state: State, a: int, b: int) -> _Value | None:
        """The address in two registers together, of which one is known and the other an index."""
        for base, other in ((a, b), (b, a)):
            known, more = state.values.get(base), state.values.get(other)
            if known is None or known.is_entry or more and (more.is_entry or known.index and more.index):
                continue
            if more:
                return _Value(known.at + more.at & _MASK, known.index or more.index)
            if known.index is None:
                return _Value(known.at, state.span(other, 4))
        return None

    @staticmethod
    def _entry(place: _Value | None) -> _Value | None:
        return replace(place, index=place.index or number(0), is_entry=True) if place else None

    def _made(self, state: State, word: int) -> tuple[int, _Value | None, Span | None]:
        """The register that an instruction gives a value that is known here, or a span."""
        opcode, d, a, b = word >> 26, word >> 21 & 31, word >> 16 & 31, word >> 11 & 31
        code = word >> 1 & 0x3FF
        if opcode in (14, 15):  # addi, addis
            more = _near(word) << 16 if opcode == 15 else _near(word)
            if a == 0:
                return d, _Value(more & _MASK), number(more & _MASK)
            value, span = state.values.get(a), state.span(a, 4).plus(more, 4)
            return d, replace(value, at=value.at + more & _MASK) if value and not value.is_entry else None, span
        if opcode in (24, 28):  # ori, andi.
            value, low = state.values.get(d), word & 0xFFFF
            if opcode == 28:
                return a, None, state.span(d, 4).masked(low)
            is_known = value and value.index is None
            return a, _Value(value.at | low) if is_known else None, None
        if opcode == 21:  # rlwinm
            return a, None, _turned(state.span(d, 4), b, word >> 6 & 31, word >> 1 & 31)
        if opcode == 32:  # lwz
            value = state.values.get(a) if a else None
            is_place = value and not value.is_entry
            return d, self._entry(replace(value, at=value.at + _near(word) & _MASK)) if is_place else None, None
        if opcode == 31 and code == 266:  # add
            return d, self._sum(state, a, b), None
        if opcode == 31 and code == 23 and a:  # lwzx
            return d, self._entry(self._sum(state, a, b)), None
        size = _NARROW.get((31, code) if opcode == 31 else opcode)
        return d, None, whole(size) if size else None

    # --- one instruction ---

    def step(self, at: int, state: State) -> Step | None:
        word = self.words[(at - self.inside.start) // 4]
        opcode, code = word >> 26, word >> 1 & 0x3FF
        if opcode in (16, 18) or opcode == 19 and code in (16, 528):
            return self._branch(at, word, state)
        d, a, b = word >> 21 & 31, word >> 16 & 31, word >> 11 & 31
        if opcode == 31 and code == 444 and d == b or opcode == 24 and not word & 0xFFFF:  # mr, nop
            value = state.values.get(d)
            state.copied(a, d, 4)
            state.values |= {a: value} if value else {}
        elif opcode == 31 and code == 467 and a | b << 5 in (8, 9):  # mtlr, mtctr
            value = state.values.get(d)
            state.values.pop(name := _LR if a == 8 else _CTR, None)
            state.values |= {name: value} if value else {}
        else:
            (to, value, span), line = self._made(state, word), _line(word)
            if line:
                state.lined(to, *line, span, 4)
            else:
                for register in _written(word):
                    state.write(register)
                if span:
                    state.write(to, span, 4)
            state.values |= {to: value} if value else {}
        self._conditions(word, state)
        return None

    @staticmethod
    def _conditions(word: int, state: State) -> None:
        opcode, code, field = word >> 26, word >> 1 & 0x3FF, word >> 23 & 7
        if opcode == 10:  # cmplwi
            state.compare(field, word >> 16 & 31, 4, word & 0xFFFF)
        elif opcode in (11, 19) or opcode == 31 and code in (0, 32) or opcode == 63 and code in (0, 32, 64):  # these set one field
            state.compared.pop(field, None)
        elif opcode in (4, 17) or opcode == 31 and code in (144, 512):  # and these any
            state.compared.clear()
        elif opcode in (13, 28, 29) or word & 1 and opcode in (20, 21, 23, 31):
            state.compared.pop(0, None)
        if opcode in (59, 63) and word & 1:
            state.compared.pop(1, None)

    def _branch(self, at: int, word: int, state: State) -> Step:
        """A branch or a call. What it shows of a compare holds on the one side or the other."""
        opcode, code = word >> 26, word >> 1 & 0x3FF
        options, bit = word >> 21 & 31, word >> 16 & 31
        always = opcode == 18 or options & 0x14 == 0x14
        taken, is_taken, falls = state.copy(), True, not always
        if opcode != 18 and not options & 4:
            for one in (state, taken):
                one.values.pop(_CTR, None)
        if not always and not options & 16:
            is_true = bool(options & 8)
            is_taken = taken.learn(bit // 4, _SHOWS.get((bit % 4, is_true), ""))
            if options & 4:
                falls = state.learn(bit // 4, _SHOWS.get((bit % 4, not is_true), ""))
        if word & 1:  # a call
            for register in (*_VOLATILE, _LR, _CTR):
                state.write(register)
            state.compared.clear()
            return Step(((at + 4, state),))
        ways = ((at + 4, state),) if falls else ()
        if opcode in (16, 18):
            size = 0x03FFFFFC if opcode == 18 else 0xFFFC
            near = (word & size ^ (size + 4 >> 1)) - (size + 4 >> 1)
            target = near & _MASK if word & 2 else at + near
            return Step(((target, taken), *ways) if is_taken else ways)
        if not is_taken:
            return Step(ways)
        value = taken.values.get(_CTR if code == 528 else _LR)
        if code == 16 and not (value and value.is_entry):  # it returns
            return Step(ways)
        return Step(ways, True, self._targets(value), taken)

    def _targets(self, value: _Value | None) -> Targets:
        if value is None or not value.is_entry or value.index.step % 4:
            return None
        index = Span(value.index.least // 4, value.index.most // 4)
        return within(entries(self.read, value.at, index, 4, "big", False), self.inside)


# What a branch shows of a compare, by the bit that it looks at and whether that is set.
_SHOWS = {
    (0, True): "below", (0, False): "from", (1, True): "above", (1, False): "upto", (2, True): "equal",
}  # fmt: skip


def _turned(span: Span, by: int, first: int, last: int) -> Span:
    """What `rlwinm` makes of a number: turned left, and only the bits from `first` to `last` kept."""
    if first > last:
        return whole(4)
    mask = _MASK >> first & _MASK << 31 - last & _MASK
    turned = span.left(by, 4) if by else span
    if turned is None and by and first >= 32 - by:  # the bits that came round, so a shift to the right
        turned = span.right(32 - by)
    return (turned or whole(4)).masked(mask)


def _line(word: int) -> tuple[int, int, int] | None:
    """The register, factor and number of an instruction that makes no more than these of it."""
    opcode, d, a, b = word >> 26, word >> 21 & 31, word >> 16 & 31, word >> 11 & 31
    if opcode == 14 and a:  # addi
        return a, 1, _near(word)
    if opcode == 21 and word >> 6 & 31 == 0 and word >> 1 & 31 == 31 - b:  # slwi
        return d, 1 << b, 0
    return None


def _written(word: int) -> tuple[int, ...]:
    """The registers that an instruction other than a branch may change."""
    opcode, d, a, code = word >> 26, word >> 21 & 31, word >> 16 & 31, word >> 1 & 0x3FF
    if opcode == 46:  # lmw
        return tuple(range(d, 32))
    if opcode == 17:  # sc
        return _VOLATILE
    if opcode == 31:
        if code in (533, 597):  # lswx, lswi
            return tuple(range(32))
        plain = code - _OVERFLOW if code - _OVERFLOW in _EXTENDED_D else code
        if plain in _EXTENDED_NONE:
            return ()
        return (d,) if plain in _EXTENDED_D else (a,) if plain in _EXTENDED_A else (d, a)
    if opcode == 4:  # paired singles, of which some step the register of an address
        return (a,)
    return (d,) * (opcode in _BY_D) + (a,) * (opcode in _BY_A)


def ppc_jumps(
    va: int, words: Sequence[int], read: Read, registers: Mapping[int, int] | None = None
) -> dict[int, Targets]:
    """Where each jump through CTR, or through LR with a table's word in it, leads to. `registers`
    are those that a program never changes, r2 and r13."""
    inside = range(va, va + 4 * len(words), 4)
    start = State({register: _Value(value) for register, value in (registers or {}).items()})
    found = follow(inside, start, _Machine(read, inside, words).step)
    # One that no way leads to is not read either.
    return {at: None for at, word in zip(inside, words) if word & 0xFC0007FF == 0x4C000420} | found
