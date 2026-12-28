"""What 32-bit PowerPC integer code does, worked out instruction by instruction. Nothing is started.

Only what CodeWarrior makes of plain C is known here: integers, loads and stores, branches and
calls. Any other instruction, a floating-point one too, ends the run as a fault, and a fault is
never a pass. What nobody set, in a register or in memory, holds what `fill` says.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

MASK = 0xFFFFFFFF
MAX_STEPS = 50_000
RETURN = 0xFFFFFFF0  # where the caller goes on
# CodeWarrior's helpers, which put r14 to r31, or the last of them, below the address in r11.
HELPER = re.compile(r"_(save|rest)gpr_(1[4-9]|2\d|3[01])")
_LR, _CTR, _XER = 8, 9, 1
_LOADS = {32: 4, 34: 1, 40: 2, 42: -2}  # by the opcode without update; negative for a signed one
_STORES = {36: 4, 38: 1, 44: 2}
_INDEXED = {23: (4, False), 87: (1, False), 279: (2, False), 343: (-2, False),
            151: (4, True), 215: (1, True), 407: (2, True)}  # fmt: skip
_LOGIC: dict[int, Callable[[int, int], int]] = {
    28: lambda s, b: s & b, 60: lambda s, b: s & ~b, 124: lambda s, b: ~(s | b), 284: lambda s, b: ~(s ^ b),
    316: lambda s, b: s ^ b, 412: lambda s, b: s | ~b, 444: lambda s, b: s | b, 476: lambda s, b: ~(s & b),
}  # fmt: skip
_CR_LOGIC: dict[int, Callable[[int, int], int]] = {
    33: lambda a, b: 1 - (a | b), 129: lambda a, b: a & (1 - b), 193: lambda a, b: a ^ b,
    225: lambda a, b: 1 - (a & b), 257: lambda a, b: a & b, 289: lambda a, b: 1 - (a ^ b),
    417: lambda a, b: a | (1 - b), 449: lambda a, b: a | b,
}  # fmt: skip


class Fault(Exception):
    """The run cannot go on, for the reason in its text."""


def signed(value: int, bits: int = 32) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def _rotate_mask(value: int, shift: int, first: int, last: int) -> tuple[int, int]:
    """`value` turned left, and the mask from bit `first` to `last`, which may go round the end."""
    turned = (value << shift | value >> (32 - shift)) & MASK
    head, tail = MASK >> first, MASK << (31 - last) & MASK
    return turned, head & tail if first <= last else head | tail


@dataclass(frozen=True)
class Text:
    """A function's code. `calls` names what the `bl` at an address goes to. `places` are the
    addresses that a linker would put into the instruction there, as an offset from r2 or r13.
    `jumps` are the targets of the jumps through a register, as the jump tables have them; None
    where nobody looked, and then a run may jump to any place in the function."""

    va: int
    words: tuple[int, ...]
    calls: Mapping[int, str]
    places: Mapping[int, int] = field(default_factory=dict)
    jumps: Mapping[int, tuple[int, ...]] | None = None

    @property
    def end(self) -> int:
        return self.va + 4 * len(self.words)

    def step(self, at: int) -> tuple[tuple[int, ...], bool]:
        """Where the instruction may jump to within the function, and whether the next can follow."""
        word = self.words[(at - self.va) // 4]
        opcode, always = word >> 26, word >> 21 & 0x14 == 0x14
        if self.jumps and at in self.jumps:
            return self.jumps[at], not always
        if word & 1 and opcode in (16, 18, 19):
            return (), True
        if opcode == 18:
            return (at + signed(word & 0x03FFFFFC, 26),), False
        if opcode == 16:
            return (at + signed(word & 0xFFFC, 16),), not always
        return (), not (opcode == 19 and word >> 1 & 0x3FF in (16, 528) and always)


class _Registers(list):
    """The registers, and in `kept` which of the caller's own still hold what the caller had there."""

    def __init__(self, values: Iterable[int]) -> None:
        super().__init__(values)
        self.kept = set(range(14, 32))

    def __setitem__(self, number: int, value: int) -> None:
        super().__setitem__(number, value)
        self.kept.discard(number)


class Processor:
    """One run. `read` and `write` are the memory, and `write` is told whether a register of the
    caller is saved there; `call` takes a name and the registers, and gives the result of a function
    that is not here."""

    def __init__(
        self, text: Text, read: Callable[[int, int], int], write: Callable[[int, int, int, bool], None],
        call: Callable[[str, list[int]], int], registers: Mapping[int, int], unset: Callable[[int], int],
    ) -> None:  # fmt: skip
        self.text, self.read, self.write, self.call, self.unset = text, read, write, call, unset
        self.r = _Registers(registers.get(number, unset(number)) for number in range(32))
        self.cr = [unset(32 + bit) & 1 for bit in range(32)]
        self.ca, self.so = unset(64) & 1, 0
        self.spr = {_LR: RETURN, _CTR: unset(65)}
        self.visited: set[int] = set()

    def run(self) -> None:
        at = self.text.va
        for _ in range(MAX_STEPS):
            if at == RETURN:
                return
            if not self.text.va <= at < self.text.end or at & 3:
                raise Fault(f"it goes to {at:#x}, outside the function")
            self.visited.add(at)
            at = self._step(self.text.words[(at - self.text.va) // 4], at) & MASK
        raise Fault("it does not end")

    # --- one instruction ---

    def _step(self, word: int, at: int) -> int:
        opcode, d, a = word >> 26, word >> 21 & 31, word >> 16 & 31
        low, r = word & 0xFFFF, self.r
        near = signed(low, 16)
        if opcode in (16, 18, 19):
            return self._flow(word, opcode, at)
        if opcode == 31:
            self._extended(word, d, a, word >> 11 & 31, at)
        elif 32 <= opcode <= 47:
            self._access(opcode, d, a, near, at)
        elif opcode in (14, 15):
            if opcode == 14 and at in self.text.places:
                r[d] = self.text.places[at]
            else:
                r[d] = ((r[a] if a else 0) + (near << 16 if opcode == 15 else near)) & MASK
        elif opcode in (12, 13):
            r[d] = self._sum(r[a], near & MASK, 0)
            if opcode == 13:
                self._record(r[d])
        elif opcode == 7:
            r[d] = signed(r[a]) * near & MASK
        elif opcode == 8:
            r[d] = self._sum(~r[a] & MASK, near & MASK, 1)
        elif opcode in (10, 11) and not d & 1:
            self._compare(d >> 2, r[a], low if opcode == 10 else near & MASK, opcode == 11)
        elif opcode in (20, 21, 23):
            shift = r[word >> 11 & 31] & 31 if opcode == 23 else word >> 11 & 31
            turned, mask = _rotate_mask(r[d], shift, word >> 6 & 31, word >> 1 & 31)
            r[a] = turned & mask | (r[a] & ~mask if opcode == 20 else 0)
            if word & 1:
                self._record(r[a])
        elif 24 <= opcode <= 29:
            other = low << 16 if opcode & 1 else low
            kind = (opcode - 24) // 2
            r[a] = r[d] | other if kind == 0 else r[d] ^ other if kind == 1 else r[d] & other
            if kind == 2:
                self._record(r[a])
        else:
            raise Fault(f"the instruction {word:08x} is not known here")
        return at + 4

    def _flow(self, word: int, opcode: int, at: int) -> int:
        code = word >> 1 & 0x3FF
        if opcode == 19 and code not in (16, 528):
            to, one, two = word >> 21 & 31, word >> 16 & 31, word >> 11 & 31
            if code == 0:
                to, one = to & 28, one & 28
                self.cr[to : to + 4] = self.cr[one : one + 4]
            elif code in _CR_LOGIC:
                self.cr[to] = _CR_LOGIC[code](self.cr[one], self.cr[two])
            else:
                raise Fault(f"the instruction {word:08x} is not known here")
            return at + 4
        if opcode == 18:
            if word & 1:
                return self._call(at)
            if at in self.text.calls:
                raise Fault("it ends in a jump to another function")
            return at + signed(word & 0x03FFFFFC, 26)
        options, bit = word >> 21 & 31, word >> 16 & 31
        if not options & 4:
            self.spr[_CTR] = (self.spr[_CTR] - 1) & MASK
        is_counted = bool(options & 4) or (self.spr[_CTR] != 0) != bool(options & 2)
        if not (is_counted and (options & 16 or self.cr[bit] == options >> 3 & 1)):
            return at + 4
        if word & 1:
            raise Fault("a call through a register or on a condition")
        if opcode == 16:
            return at + signed(word & 0xFFFC, 16)
        to = self.spr[_LR if code == 16 else _CTR] & ~3
        if to != RETURN and self.text.jumps is not None and to not in self.text.jumps.get(at, ()):
            raise Fault(f"the jump at {at:#x} goes to {to:#x}, which no table lists")
        return to

    def _call(self, at: int) -> int:
        name = self.text.calls.get(at)
        if name is None:
            raise Fault(f"the call at {at:#x} goes to something without a name")
        self.spr[_LR] = at + 4
        if helper := HELPER.fullmatch(name):
            for number in range(int(helper[2]), 32):
                self._move(4, helper[1] == "save", number, self.r[11] - 4 * (32 - number))
            return at + 4
        result = self.call(name, self.r[3:11])
        for number in (0, *range(3, 13)):  # what a callee may leave in them is not known
            self.r[number] = self.unset(number)
        self.r[3], self.ca, self.spr[_CTR] = result & MASK, self.unset(64) & 1, self.unset(65)
        for bit in (*range(8), *range(20, 32)):
            self.cr[bit] = self.unset(32 + bit) & 1
        return at + 4

    def _access(self, opcode: int, d: int, a: int, near: int, at: int) -> None:
        r = self.r
        place = self.text.places.get(at, ((r[a] if a else 0) + near) & MASK)
        if opcode in (46, 47):  # lmw, stmw
            for number in range(d, 32):
                self._move(4, opcode == 47, number, place + 4 * (number - d))
            return
        base = opcode & ~1
        is_store = base in _STORES
        self._move((_STORES if is_store else _LOADS)[base], is_store, d, place)
        if opcode & 1:
            r[a] = place

    def _move(self, size: int, is_store: bool, number: int, place: int) -> None:
        place &= MASK
        if is_store:
            self.write(place, size, self.r[number] & ((1 << 8 * size) - 1), number in self.r.kept)
        else:
            value = self.read(place, abs(size))
            self.r[number] = signed(value, -8 * size) & MASK if size < 0 else value

    def _record(self, value: int) -> None:
        self._compare(0, value, 0, True)

    def _compare(self, place: int, one: int, two: int, is_signed: bool) -> None:
        if is_signed:
            one, two = signed(one), signed(two)
        self.cr[4 * place : 4 * place + 4] = [int(one < two), int(one > two), int(one == two), self.so]

    def _sum(self, one: int, two: int, carry: int) -> int:
        whole = one + two + carry
        self.ca = whole >> 32
        return whole & MASK

    def _extended(self, word: int, d: int, a: int, b: int, at: int) -> None:
        code, r = word >> 1 & 0x3FF, self.r
        if code in (0, 32) and not d & 1:
            return self._compare(d >> 2, r[a], r[b], code == 0)
        if code & ~32 in _INDEXED and (code in _INDEXED or code & 32):
            size, is_store = _INDEXED[code & ~32 if code not in _INDEXED else code]
            place = ((r[a] if a else 0) + r[b]) & MASK
            self._move(size, is_store, d, place)
            if code not in _INDEXED:
                r[a] = place
            return None
        if code in (339, 467, 19, 144):
            return self._special(word, code, d)
        if code in _LOGIC:
            to, value = a, _LOGIC[code](r[d], r[b])
        elif code in (24, 536, 792, 824):
            to, value = a, self._shift(code, r[d], b if code == 824 else r[b] & 63)
        elif code == 26:
            to, value = a, 32 - r[d].bit_length()
        elif code in (922, 954):
            to, value = a, signed(r[d], 16 if code == 922 else 8)
        else:
            to, value = d, self._arithmetic(word, code, r[a], r[b])
        r[to] = value & MASK
        if word & 1:
            self._record(r[to])
        return None

    def _special(self, word: int, code: int, d: int) -> None:
        if code == 19:  # mfcr
            self.r[d] = sum(bit << (31 - at) for at, bit in enumerate(self.cr))
            return
        if code == 144:  # mtcrf
            for at in range(32):
                if word >> 12 & (0x80 >> at // 4):
                    self.cr[at] = self.r[d] >> (31 - at) & 1
            return
        name = word >> 16 & 31 | (word >> 11 & 31) << 5
        if name not in (_LR, _CTR):
            raise Fault(f"the special register {name} is not known here")
        if code == 339:
            self.r[d] = self.spr[name]
        else:
            self.spr[name] = self.r[d]

    def _shift(self, code: int, value: int, by: int) -> int:
        if code == 24:
            return value << by if by < 32 else 0
        if code == 536:
            return value >> by if by < 32 else 0
        number, by = signed(value), min(by, 63)
        self.ca = int(number < 0 and number & ((1 << by) - 1) != 0)
        return number >> by

    def _arithmetic(self, word: int, code: int, one: int, two: int) -> int:
        inverse = ~one & MASK
        if code == 266:
            return one + two
        if code == 40:
            return two - one
        if code == 104:
            return -one
        if code == 235:
            return one * two
        if code in (11, 75):
            return (one * two if code == 11 else signed(one) * signed(two)) >> 32
        if code in (459, 491):
            if two == 0 or code == 491 and (one, two) == (0x80000000, MASK):
                raise Fault("a division without a result")
            if code == 459:
                return one // two
            quotient = abs(signed(one)) // abs(signed(two))
            return -quotient if (signed(one) < 0) != (signed(two) < 0) else quotient
        sums = {
            8: (inverse, two, 1), 10: (one, two, 0), 136: (inverse, two, self.ca), 138: (one, two, self.ca),
            200: (inverse, 0, self.ca), 202: (one, 0, self.ca), 232: (inverse, MASK, self.ca), 234: (one, MASK, self.ca),
        }  # fmt: skip
        if code not in sums:
            raise Fault(f"the instruction {word:08x} is not known here")
        return self._sum(*sums[code])
