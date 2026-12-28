"""The MC68000's arithmetic, with its condition codes and the clocks that depend on the operands.

Each maker returns a function of the operands that sets the codes in `ccr`, a list of one number, and
returns the result. The operands are already cut to `size` bytes. X is 0x10, N 8, Z 4, V 2 and C 1.

What Motorola leaves undefined follows measurements of the chip: N and V of the decimal instructions,
and N and Z after a division whose quotient does not fit.
"""
from __future__ import annotations

from typing import Callable

X, N, Z, V, C = 0x10, 8, 4, 2, 1
Binary = Callable[[int, int], int]  # (source, destination) -> result
Unary = Callable[[int], int]


def limits(size: int) -> tuple[int, int]:
    """All bits of an operand of `size` bytes, and its sign bit."""
    return (1 << 8 * size) - 1, 1 << 8 * size - 1


def signed(value: int, size: int) -> int:
    return value - (1 << 8 * size) if value >> 8 * size - 1 else value


def adder(ccr: list[int], size: int, *, extended: bool = False) -> Binary:
    mask, sign = limits(size)

    def add(source: int, dest: int) -> int:
        full = source + dest
        result = full & mask
        ccr[0] = (
            (0x11 if full > mask else 0) | (8 if result & sign else 0) | (0 if result else 4)
            | (2 if (source ^ result) & (dest ^ result) & sign else 0)
        )  # fmt: skip
        return result

    def add_extended(source: int, dest: int) -> int:
        before = ccr[0]
        full = source + dest + (before >> 4)
        result = full & mask
        ccr[0] = (
            (0x11 if full > mask else 0) | (8 if result & sign else 0) | (0 if result else before & 4)
            | (2 if (source ^ result) & (dest ^ result) & sign else 0)
        )  # fmt: skip
        return result

    return add_extended if extended else add


def subtracter(ccr: list[int], size: int, *, extended: bool = False) -> Binary:
    """dest - source."""
    mask, sign = limits(size)

    def subtract(source: int, dest: int) -> int:
        full = dest - source
        result = full & mask
        ccr[0] = (
            (0x11 if full < 0 else 0) | (8 if result & sign else 0) | (0 if result else 4)
            | (2 if (source ^ dest) & (dest ^ result) & sign else 0)
        )  # fmt: skip
        return result

    def subtract_extended(source: int, dest: int) -> int:
        before = ccr[0]
        full = dest - source - (before >> 4)
        result = full & mask
        ccr[0] = (
            (0x11 if full < 0 else 0) | (8 if result & sign else 0) | (0 if result else before & 4)
            | (2 if (source ^ dest) & (dest ^ result) & sign else 0)
        )  # fmt: skip
        return result

    return subtract_extended if extended else subtract


def comparer(ccr: list[int], size: int) -> Binary:
    """A subtraction that leaves X alone. What it returns is of no use."""
    mask, sign = limits(size)

    def compare(source: int, dest: int) -> int:
        full = dest - source
        result = full & mask
        ccr[0] = (
            ccr[0] & 0x10 | (1 if full < 0 else 0) | (8 if result & sign else 0) | (0 if result else 4)
            | (2 if (source ^ dest) & (dest ^ result) & sign else 0)
        )  # fmt: skip
        return result

    return compare


def tester(ccr: list[int], size: int) -> Unary:
    """N and Z of a value, as MOVE and the logical instructions leave them."""
    sign = limits(size)[1]

    def test(value: int) -> int:
        ccr[0] = ccr[0] & 0x10 | (8 if value & sign else 0) | (0 if value else 4)
        return value

    return test


def _left(kind: str, bits: int) -> Callable[[int, int], tuple[int, int, int]]:
    mask = (1 << bits) - 1

    def arithmetic(value: int, count: int) -> tuple[int, int, int]:
        if count >= bits:  # V says whether the sign ever changed on the way
            return 0, value & 1 if count == bits else 0, 2 if value else 0
        gone = value >> bits - 1 - count
        changed = gone not in (0, (2 << count) - 1)
        return value << count & mask, value >> bits - count & 1, 2 if changed else 0

    def logical(value: int, count: int) -> tuple[int, int, int]:
        return value << count & mask, value << count >> bits & 1, 0

    return arithmetic if kind == "as" else logical


def _right(kind: str, bits: int) -> Callable[[int, int], tuple[int, int, int]]:
    mask = (1 << bits) - 1

    def arithmetic(value: int, count: int) -> tuple[int, int, int]:
        value = signed(value, bits // 8)
        return value >> count & mask, value >> count - 1 & 1, 0

    def logical(value: int, count: int) -> tuple[int, int, int]:
        return value >> count, value >> count - 1 & 1, 0

    return arithmetic if kind == "as" else logical


def shifter(ccr: list[int], size: int, kind: str, *, left: bool) -> Binary:
    """(count, value) -> result. `kind` is `as`, `ls`, `rox` or `ro`, as in the instructions' names."""
    bits, (mask, sign) = 8 * size, limits(size)
    test = tester(ccr, size)
    move = _left(kind, bits) if left else _right(kind, bits)

    def shift(count: int, value: int) -> int:
        if not count:
            return test(value)
        result, out, overflow = move(value, count)
        ccr[0] = 0x11 * out | overflow | (8 if result & sign else 0) | (0 if result else 4)
        return result

    def rotate(count: int, value: int) -> int:
        turn = count % bits
        if not left:
            turn = -turn % bits
        result = (value << turn | value >> bits - turn) & mask
        test(result)
        if count and (result & 1 if left else result & sign):
            ccr[0] |= 1
        return result

    def rotate_extended(count: int, value: int) -> int:
        wide, turn = ccr[0] >> 4 << bits | value, count % (bits + 1)
        if not left:
            turn = -turn % (bits + 1)
        wide = (wide << turn | wide >> bits + 1 - turn) & (2 << bits) - 1
        result = wide & mask
        ccr[0] = 0x11 * (wide >> bits) | (8 if result & sign else 0) | (0 if result else 4)
        return result

    return {"rox": rotate_extended, "ro": rotate}.get(kind, shift)


def decimal_adder(ccr: list[int]) -> Binary:
    def add(source: int, dest: int) -> int:
        full = source + dest + (ccr[0] >> 4)
        carries = (source & dest | ~full & (source | dest)) & 0x88
        digits = ((full + 0x66 ^ full) & 0x110) >> 1
        result = full + (carries | digits) - ((carries | digits) >> 2)
        _decimal(ccr, result, (carries | full & ~result) & 0x80, ~full & result)
        return result & 0xFF

    return add


def decimal_subtracter(ccr: list[int]) -> Binary:
    def subtract(source: int, dest: int) -> int:
        full = dest - source - (ccr[0] >> 4) & 0xFF
        borrows = (~dest & source | full & (~dest | source)) & 0x88
        result = full - (borrows - (borrows >> 2))
        _decimal(ccr, result, (borrows | ~full & result) & 0x80, full & ~result)
        return result & 0xFF

    return subtract


def _decimal(ccr: list[int], result: int, carry: int, overflow: int) -> None:
    """Z is only ever cleared, so that it holds for a number of many digits."""
    ccr[0] = (
        (0x11 if carry else 0) | (8 if result & 0x80 else 0) | (0 if result & 0xFF else ccr[0] & 4)
        | (2 if overflow & 0x80 else 0)
    )  # fmt: skip


def multiply(ccr: list[int], source: int, dest: int, *, is_signed: bool) -> int:
    source, dest = source & 0xFFFF, dest & 0xFFFF
    if is_signed:
        source, dest = signed(source, 2), signed(dest, 2)
    return tester(ccr, 4)(source * dest & 0xFFFFFFFF)


def multiply_clocks(source: int, *, is_signed: bool) -> int:
    """Two for each bit that is set, or with a sign for each place where neighbouring bits differ."""
    if is_signed:
        source ^= source << 1
    return 38 + 2 * (source & 0xFFFF).bit_count()


def divide(ccr: list[int], source: int, dest: int, *, is_signed: bool) -> int:
    """32 bits by 16: the remainder over the quotient. A quotient that does not fit leaves `dest` as
    it is. The divisor is not 0, which is an exception."""
    if is_signed:
        above, below = signed(dest, 4), signed(source, 2)
        quotient = abs(above) // abs(below)
        quotient = -quotient if (above < 0) != (below < 0) else quotient
        rest, fits = above - quotient * below, -0x8000 <= quotient <= 0x7FFF
    else:
        quotient, rest = divmod(dest, source)
        fits = quotient <= 0xFFFF
    if not fits:
        ccr[0] = ccr[0] & 0x10 | 8 | 2
        return dest
    tester(ccr, 2)(quotient & 0xFFFF)
    return (rest & 0xFFFF) << 16 | quotient & 0xFFFF


def divide_clocks(source: int, dest: int, *, is_signed: bool) -> int:
    """The chip divides bit by bit, and each step takes as long as what it finds needs."""
    if is_signed:
        above, below = signed(dest, 4), signed(source, 2)
        clocks = 14 if above < 0 else 12
        if abs(above) >> 16 >= abs(below):
            return clocks + 4
        quotient = abs(above) // abs(below)
        clocks += 110
        if below >= 0:
            clocks += 2 if above < 0 else -2
        return clocks + 2 * (15 - (quotient >> 1 & 0x7FFF).bit_count())
    if dest >> 16 >= source:
        return 10
    clocks, divisor = 76, source << 16
    for _ in range(15):
        high = dest >> 31
        dest = dest << 1 & 0xFFFFFFFF
        if high:
            dest = dest - divisor & 0xFFFFFFFF
        elif dest >= divisor:
            dest -= divisor
            clocks += 2
        else:
            clocks += 4
    return clocks
