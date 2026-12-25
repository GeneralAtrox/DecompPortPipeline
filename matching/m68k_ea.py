"""The operands of MC68000 instructions as functions: each way of addressing is worked out once, when an
instruction is decoded, and then only called.

A function that gives an address also steps the register of `(an)+` and `-(an)`, so it is called once
in each run of its instruction.
"""
from __future__ import annotations

from typing import Callable, NamedTuple, Sequence

from arch.m68k_decode import (
    ABS_L,
    ABS_W,
    AN,
    DISP,
    DN,
    IMM,
    IND,
    INDEX,
    PC_DISP,
    PC_INDEX,
    POST,
    PRE,
    Operand,
    signed,
)
from matching.m68k_bus import MdBus

WRAP = 0xFFFFFFFF
Address = Callable[[], int]
Load = Callable[[], int]
Store = Callable[[int], None]
# Clocks to find and transfer an operand: a byte or a word, and a long.
_CLOCKS = {
    DN: (0, 0), AN: (0, 0), IND: (4, 8), POST: (4, 8), PRE: (6, 10), DISP: (8, 12), INDEX: (10, 14),
    ABS_W: (8, 12), ABS_L: (12, 16), PC_DISP: (8, 12), PC_INDEX: (10, 14), IMM: (4, 8),
}  # fmt: skip


def clocks_of(kind: int, size: int) -> int:
    return _CLOCKS[kind][size == 4]


class Code(NamedTuple):
    """One instruction's words and where it is. `after` is the address behind it."""

    va: int
    words: Sequence[int]
    after: int


class Operands:
    """Makes the functions for one processor, whose registers are the lists `d` and `a`."""

    def __init__(self, d: list[int], a: list[int], bus: MdBus) -> None:
        self.d, self.a, self.bus = d, a, bus

    def _indexed(self, word: int, base: Address | int) -> Address:
        """The base, a register and the word's low byte. Bits 8 to 10 mean nothing here."""
        registers, number = self.a if word & 0x8000 else self.d, word >> 12 & 7
        near, whole = signed(word & 0xFF, 8), bool(word & 0x800)
        from_register = not isinstance(base, int)

        def indexed() -> int:
            index = registers[number]
            if not whole:
                index = (index & 0x7FFF) - (index & 0x8000)
            return (base() if from_register else base) + index + near & WRAP

        return indexed

    def address(self, code: Code, place: Operand, size: int) -> Address:
        a, kind, reg = self.a, place.kind, place.register
        if kind == IND:
            return lambda: a[reg]
        step = 2 if size == 1 and reg == 7 else size  # the stack pointer stays even
        if kind == POST:

            def after() -> int:
                at = a[reg]
                a[reg] = at + step & WRAP
                return at

            return after
        if kind == PRE:

            def before() -> int:
                a[reg] = at = a[reg] - step & WRAP
                return at

            return before
        word = code.words[place.word]
        if kind == DISP:
            near = signed(word, 16)
            return lambda: a[reg] + near & WRAP
        if kind == INDEX:
            return self._indexed(word, lambda: a[reg])
        if kind == PC_INDEX:
            return self._indexed(word, code.va + 2 * place.word)
        if kind == ABS_W:
            fixed = signed(word, 16) & WRAP
        elif kind == ABS_L:
            fixed = word << 16 | code.words[place.word + 1]
        else:
            fixed = code.va + 2 * place.word + signed(word, 16) & WRAP
        return lambda: fixed

    def load(self, code: Code, place: Operand, size: int) -> Load:
        kind, reg, mask = place.kind, place.register, (1 << 8 * size) - 1
        if kind in (DN, AN):
            registers = self.d if kind == DN else self.a
            if size == 4:
                return lambda: registers[reg]
            return lambda: registers[reg] & mask
        if kind == IMM:
            fixed = code.words[place.word] & mask
            if size == 4:
                fixed = code.words[place.word] << 16 | code.words[place.word + 1]
            return lambda: fixed
        read, at, a = self.bus.read[size], self.address(code, place, size), self.a
        if kind == IND:
            return lambda: read(a[reg])
        return lambda: read(at())

    def _keep(self, reg: int, size: int) -> Store:
        """Set a data register. The bits above a byte or a word stay as they are."""
        d, mask = self.d, (1 << 8 * size) - 1
        above = WRAP ^ mask

        def keep(value: int) -> None:
            d[reg] = d[reg] & above | value

        def whole(value: int) -> None:
            d[reg] = value

        return whole if size == 4 else keep

    def store(self, code: Code, place: Operand, size: int) -> Store:
        """For a value that is already cut to the size. Not for address registers."""
        if place.kind == DN:
            return self._keep(place.register, size)
        write, at = self.bus.write[size], self.address(code, place, size)
        return lambda value: write(at(), value)

    def change(
        self, code: Code, place: Operand, size: int, made: Callable[[int], int]
    ) -> Callable[[], int]:
        """Read the operand, work it over and write it back to the same place."""
        after = code.after
        if place.kind == DN:
            load, store = self.load(code, place, size), self._keep(place.register, size)

            def in_register() -> int:
                store(made(load()))
                return after

            return in_register
        read, write = self.bus.read[size], self.bus.write[size]
        at = self.address(code, place, size)

        def in_memory() -> int:
            address = at()
            write(address, made(read(address)))
            return after

        return in_memory
