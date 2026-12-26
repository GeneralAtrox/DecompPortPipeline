"""MC68000 instructions of lines 4 to 6: branches, subroutines, the stack, the status register, and what
has a single operand. The makers are as in `m68k_ops`.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable

from arch.m68k_decode import (
    ABS_L,
    ABS_W,
    DISP,
    DN,
    ILLEGAL,
    IND,
    INDEX,
    PC_DISP,
    PC_INDEX,
    POST,
    PRE,
    Shape,
    signed,
)
from matching import m68k_alu as alu
from matching.m68k_bus import ADDRESS, Fault
from matching.m68k_ea import WRAP, Code, clocks_of
from matching.m68k_ops import Made, cpu_only

if TYPE_CHECKING:
    from matching.m68k_cpu import M68kCpu

_LEA = {IND: 4, DISP: 8, INDEX: 12, ABS_W: 8, ABS_L: 12, PC_DISP: 8, PC_INDEX: 12}
_JMP = {IND: 8, DISP: 10, INDEX: 14, ABS_W: 10, ABS_L: 12, PC_DISP: 10, PC_INDEX: 14}
_MOVEM = {IND: 8, POST: 8, PRE: 8, DISP: 12, INDEX: 14, ABS_W: 12, ABS_L: 16, PC_DISP: 12, PC_INDEX: 14}


def _holds(condition: int, ccr: int) -> bool:
    n, z, v, c = bool(ccr & 8), bool(ccr & 4), bool(ccr & 2), bool(ccr & 1)
    plain = (True, not (c or z), not c, not z, not v, not n, n == v, not z and n == v)[condition >> 1]
    return plain != bool(condition & 1)


# Whether each of the 16 conditions holds, for each of the 32 states of the codes.
CONDITIONS = tuple(tuple(_holds(condition, ccr) for ccr in range(32)) for condition in range(16))


def _branch(cpu: M68kCpu, code: Code) -> Made:
    op, ccr, more, after = code.words[0], cpu.ccr, cpu.more, code.after
    short, condition = bool(op & 0xFF), op >> 8 & 15
    near = signed(op & 0xFF, 8) if short else signed(code.words[1], 16)
    target = code.va + 2 + near & ADDRESS
    if condition == 0:
        return lambda: target, 10
    if condition == 1:
        return _call(cpu, after, lambda: target), 18
    holds, missed = CONDITIONS[condition], -2 if short else 2

    def branch() -> int:
        if holds[ccr[0]]:
            return target
        more[0] += missed
        return after

    return branch, 10


def _call(cpu: M68kCpu, after: int, target: Callable[[], int]) -> Callable[[], int]:
    a, write = cpu.a, cpu.bus.write[4]

    def call() -> int:
        where = target()
        a[7] = top = a[7] - 4 & WRAP
        write(top, after)
        return where & ADDRESS

    return call


def _loop(cpu: M68kCpu, code: Code) -> Made:
    """DBcc counts the low word of its register, unless the condition holds, and changes no codes."""
    op, d, ccr, more, after = code.words[0], cpu.d, cpu.ccr, cpu.more, code.after
    holds, reg = CONDITIONS[op >> 8 & 15], op & 7
    target = code.va + 2 + signed(code.words[1], 16) & ADDRESS

    def loop() -> int:
        if holds[ccr[0]]:
            more[0] += 2
            return after
        value = d[reg]
        if value & 0xFFFF:
            d[reg] = value - 1
            return target
        d[reg] = value | 0xFFFF
        more[0] += 4
        return after

    return loop, 10


def _set_byte(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    """Scc. A register takes two clocks more when it is set."""
    op, ccr, more, after, place = code.words[0], cpu.ccr, cpu.more, code.after, shape.operands[0]
    holds, store = CONDITIONS[op >> 8 & 15], cpu.operands.store(code, place, 1)
    extra = 2 if place.kind == DN else 0

    def set_byte() -> int:
        if holds[ccr[0]]:
            more[0] += extra
            store(0xFF)
        else:
            store(0)
        return after

    return set_byte, 4 if place.kind == DN else 8 + clocks_of(place.kind, 1)


def _movem(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    op, size, after, place = code.words[0], shape.size, code.after, shape.operands[0]
    d, a, mask, reg = cpu.d, cpu.a, code.words[1], place.register
    chosen = [(d if bit < 8 else a, bit & 7) for bit in range(16) if mask >> bit & 1]
    read, write, low = cpu.operands.bus.read[size], cpu.bus.write[size], (1 << 8 * size) - 1
    clocks = _MOVEM[place.kind] + (8 if size == 4 else 4) * len(chosen) + (4 if op & 0x400 else 0)
    if place.kind == PRE:  # from a7 down to d0, and the mask is the other way round
        down = [(a if bit < 8 else d, 7 - (bit & 7)) for bit in range(16) if mask >> bit & 1]

        def push() -> int:
            at = a[reg]
            for bank, number in down:
                at = at - size & WRAP
                write(at, bank[number] & low)
            a[reg] = at
            return after

        return push, clocks
    start = (lambda: a[reg]) if place.kind == POST else cpu.operands.address(code, place, size)

    def save() -> int:
        at = start()
        for bank, number in chosen:
            write(at, bank[number] & low)
            at += size
        return after

    def restore() -> int:
        at = start()
        for bank, number in chosen:
            value = read(at)
            bank[number] = value | 0xFFFF0000 if size == 2 and value & 0x8000 else value
            at = at + size & WRAP
        if place.kind == POST:
            a[reg] = at
        return after

    return restore if op & 0x400 else save, clocks


def _stack(cpu: M68kCpu, code: Code) -> Made:
    """LINK, UNLK and the moves of the user's stack pointer."""
    op, a, other, after = code.words[0], cpu.a, cpu.other_sp, code.after
    reg, read, write = op & 7, cpu.operands.bus.read[4], cpu.bus.write[4]
    if op & 0xF8 == 0x50:
        room = signed(code.words[1], 16)

        def link() -> int:
            pushed = a[reg]
            a[7] = top = a[7] - 4 & WRAP
            write(top, top if reg == 7 else pushed)  # `link a7` saves the pointer after its step
            a[reg] = top
            a[7] = a[7] + room & WRAP
            return after

        return link, 16
    if op & 0xF8 == 0x58:

        def unlink() -> int:
            at = a[reg]
            a[7] = at + 4 & WRAP
            a[reg] = read(at)
            return after

        return unlink, 12

    def swap_pointer() -> int:
        if op & 8:
            a[reg] = other[0]
        else:
            other[0] = a[reg]
        return after

    return cpu_only(cpu, swap_pointer), 4


def _raise(text: str) -> Callable[[], int]:
    def fail() -> int:
        raise Fault(text)

    return fail


def _special(cpu: M68kCpu, code: Code) -> Made:
    """0x4E70 to 0x4E77."""
    op, a, ccr, after, read = code.words[0], cpu.a, cpu.ccr, code.after, cpu.operands.bus.read

    def pop() -> int:
        value = read[4](a[7])
        a[7] = a[7] + 4 & WRAP
        return value & ADDRESS

    def pop_status() -> int:
        value = read[2](a[7])
        a[7] = a[7] + 2 & WRAP
        return value

    def return_from_exception() -> int:
        status = pop_status()
        back = pop()
        cpu.set_sr(status)  # the last thing, since it may exchange the stacks
        return back

    def return_with_codes() -> int:
        ccr[0] = pop_status() & 0x1F
        return pop()

    def trap_on_overflow() -> int:
        if ccr[0] & 2:
            raise Fault("exception 7: TRAPV")
        return after

    return {
        0x4E70: (cpu_only(cpu, lambda: after), 132),
        0x4E71: (lambda: after, 4),
        0x4E72: (_raise("STOP waits for an interrupt, which is not modelled"), 4),
        0x4E73: (cpu_only(cpu, return_from_exception), 20),
        0x4E75: (pop, 16),
        0x4E76: (trap_on_overflow, 4),
        0x4E77: (return_with_codes, 20),
    }[op]


def _widen(cpu: M68kCpu, code: Code) -> Made:
    """EXT and SWAP."""
    op, d, reg, after = code.words[0], cpu.d, code.words[0] & 7, code.after
    word, long = alu.tester(cpu.ccr, 2), alu.tester(cpu.ccr, 4)

    def to_word() -> int:
        value = d[reg]
        d[reg] = value & 0xFFFF0000 | word(signed(value & 0xFF, 8) & 0xFFFF)
        return after

    def to_long() -> int:
        d[reg] = long(signed(d[reg] & 0xFFFF, 16) & WRAP)
        return after

    def swap() -> int:
        d[reg] = long(d[reg] << 16 & WRAP | d[reg] >> 16)
        return after

    return {0x4840: swap, 0x4880: to_word, 0x48C0: to_long}[op & 0xFFF8], 4


def _status(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    """MOVE from and to the status register."""
    top, place, after, ccr = code.words[0] & 0xFFC0, shape.operands[0], code.after, cpu.ccr
    if top == 0x40C0:
        store = cpu.operands.store(code, place, 2)

        def out() -> int:
            store(cpu.sr)
            return after

        return out, 6 if place.kind == DN else 8 + clocks_of(place.kind, 2)
    load = cpu.operands.load(code, place, 2)

    def codes() -> int:
        ccr[0] = load() & 0x1F
        return after

    def whole() -> int:
        cpu.set_sr(load())
        return after

    return codes if top == 0x44C0 else cpu_only(cpu, whole), 12 + clocks_of(place.kind, 2)


def _single(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    """NEGX, CLR, NEG, NOT, TST, TAS and NBCD."""
    op, size, ccr, place, after = code.words[0], shape.size, cpu.ccr, shape.operands[0], code.after
    test, long, mask = alu.tester(ccr, size), size == 4, (1 << 8 * size) - 1
    transfer, in_register = clocks_of(place.kind, size), place.kind == DN
    if op >> 8 == 0x4A:
        if op & 0xC0 == 0xC0:
            made = cpu.operands.change(code, place, 1, lambda value: test(value) | 0x80)
            return made, 4 if in_register else 10 + transfer
        load = cpu.operands.load(code, place, size)

        def tested() -> int:
            test(load())
            return after

        return tested, 4 + transfer
    if op >> 8 == 0x48:
        decimal = alu.decimal_subtracter(ccr)
        made = cpu.operands.change(code, place, 1, lambda value: decimal(value, 0))
        return made, 6 if in_register else 8 + transfer
    take = alu.subtracter(ccr, size, extended=op >> 8 == 0x40)
    work = {
        0x40: lambda value: take(value, 0), 0x44: lambda value: take(value, 0),
        0x42: lambda value: test(0), 0x46: lambda value: test(value ^ mask),
    }[op >> 8]  # fmt: skip
    made = cpu.operands.change(code, place, size, work)
    if in_register:
        return made, 6 if long else 4
    return made, (12 if long else 8) + transfer


def _line_4(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    op, a, d, ccr, after = code.words[0], cpu.a, cpu.d, cpu.ccr, code.after
    top = op & 0xFFC0
    if op == ILLEGAL or op & 0xFFF0 == 0x4E40:
        number = 4 if op == ILLEGAL else 32 + (op & 15)
        return _raise(f"exception {number}: {'ILLEGAL' if number == 4 else 'TRAP'}"), 0
    if op & 0xFFF8 in (0x4E50, 0x4E58, 0x4E60, 0x4E68):
        return _stack(cpu, code)
    if op & 0xFFF8 == 0x4E70:
        return _special(cpu, code)
    if op & 0xFFF8 in (0x4840, 0x4880, 0x48C0):
        return _widen(cpu, code)
    place = shape.operands[0]
    if op & 0xFB80 == 0x4880:
        return _movem(cpu, code, shape)
    if top in (0x40C0, 0x44C0, 0x46C0):
        return _status(cpu, code, shape)
    if op & 0x100 and op & 0xC0 == 0x80:
        load, reg = cpu.operands.load(code, place, 2), op >> 9 & 7

        def check() -> int:
            limit, value = signed(load(), 16), signed(d[reg] & 0xFFFF, 16)
            if not 0 <= value <= limit:
                raise Fault("exception 6: CHK")
            ccr[0] = ccr[0] & 0x18 | (0 if value else 4)
            return after

        return check, 10 + clocks_of(place.kind, 2)
    if top not in (0x4840, 0x4E80, 0x4EC0) and not op & 0x100:
        return _single(cpu, code, shape)
    where = cpu.operands.address(code, place, 4)
    if top == 0x4EC0:
        return lambda: where() & ADDRESS, _JMP[place.kind]
    if top == 0x4E80:
        return _call(cpu, after, where), 8 + _JMP[place.kind]
    if top == 0x4840:
        write = cpu.bus.write[4]

        def push_address() -> int:
            value = where()
            a[7] = at = a[7] - 4 & WRAP
            write(at, value)
            return after

        return push_address, 8 + _LEA[place.kind]
    reg = op >> 9 & 7

    def load_address() -> int:
        a[reg] = where()
        return after

    return load_address, _LEA[place.kind]


def control_operation(cpu: M68kCpu, code: Code, shape: Shape) -> Made | None:
    """None for ADDQ and SUBQ, which are arithmetic."""
    op = code.words[0]
    if op >> 12 == 4:
        return _line_4(cpu, code, shape)
    if op >> 12 == 6:
        return _branch(cpu, code)
    if op & 0xC0 != 0xC0:
        return None
    return _loop(cpu, code) if op & 0x38 == 8 else _set_byte(cpu, code, shape)
