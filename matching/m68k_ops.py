"""MC68000 instructions that work on data: moves, arithmetic, logic, bits, decimals and shifts.

Every maker gets the processor, the instruction and its `Shape`, and gives a function that does the
instruction and returns the next address, with the clocks it takes.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable

from arch.m68k_decode import AN, DN, IMM, POST, PRE, Operand, Shape, signed
from matching import m68k_alu as alu
from matching.m68k_bus import PRIVILEGE, Fault
from matching.m68k_ea import WRAP, Code, clocks_of

if TYPE_CHECKING:
    from matching.m68k_cpu import M68kCpu

Made = tuple[Callable[[], int], int]
_AT_ONCE = (DN, AN, IMM)  # operands that leave the bus free, so that a long sum takes longer
_SHIFTS = ("as", "ls", "rox", "ro")


def _immediate(code: Code, size: int) -> int:
    return code.words[1] << 16 | code.words[2] if size == 4 else code.words[1] & (1 << 8 * size) - 1


def _with_register(cpu: M68kCpu, code: Code, shape: Shape, work: alu.Binary, *, keeps: bool) -> Callable[[], int]:
    """`work` of an operand and a data register, which takes the result unless it `keeps` its value."""
    size, after = shape.size, code.after
    reg = code.words[0] >> 9 & 7
    load, d = cpu.operands.load(code, shape.operands[0], size), cpu.d
    if keeps:
        mine = cpu.operands.load(code, Operand(DN, reg, 0), size)

        def compare() -> int:
            work(load(), mine())
            return after

        return compare
    if size == 4:

        def long() -> int:
            d[reg] = work(load(), d[reg])
            return after

        return long
    mask = (1 << 8 * size) - 1
    above = WRAP ^ mask

    def short() -> int:
        source, dest = load(), d[reg]
        d[reg] = dest & above | work(source, dest & mask)
        return after

    return short


def _between(cpu: M68kCpu, code: Code, size: int, work: alu.Binary, kind: int, *, keeps: bool = False) -> Callable[[], int]:
    """`work` of two operands of one kind, such as `-(ay),-(ax)`: first ry, then rx."""
    op, after = code.words[0], code.after
    source, dest = Operand(kind, op & 7, 0), Operand(kind, op >> 9 & 7, 0)
    load = cpu.operands.load(code, source, size)
    if keeps:
        other = cpu.operands.load(code, dest, size)

        def compare() -> int:
            first = load()
            work(first, other())
            return after

        return compare
    if kind == DN:
        return cpu.operands.change(code, dest, size, lambda value: work(load(), value))
    at, read, write = cpu.operands.address(code, dest, size), cpu.operands.bus.read[size], cpu.bus.write[size]

    def in_memory() -> int:
        first = load()
        address = at()
        write(address, work(first, read(address)))
        return after

    return in_memory


def _move(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    (source, dest), size, after = shape.operands, shape.size, code.after
    load = cpu.operands.load(code, source, size)
    clocks = 4 + clocks_of(source.kind, size)
    if dest.kind == AN:
        a, reg = cpu.a, dest.register

        def to_address() -> int:
            value = load()
            a[reg] = value | 0xFFFF0000 if size == 2 and value & 0x8000 else value
            return after

        return to_address, clocks
    # Writing takes no time of its own before -(an), other than reading.
    clocks += clocks_of(POST if dest.kind == PRE else dest.kind, size)
    test, store = alu.tester(cpu.ccr, size), cpu.operands.store(code, dest, size)

    def move() -> int:
        store(test(load()))
        return after

    return move, clocks


def _to_status(cpu: M68kCpu, code: Code, shape: Shape, work: alu.Binary) -> Made:
    value, after, ccr = _immediate(code, shape.size), code.after, cpu.ccr
    if shape.size == 1:

        def codes() -> int:
            ccr[0] = work(value, ccr[0]) & 0x1F
            return after

        return codes, 20

    def status() -> int:
        cpu.set_sr(work(value, cpu.sr))
        return after

    return cpu_only(cpu, status), 20


def cpu_only(cpu: M68kCpu, done: Callable[[], int]) -> Callable[[], int]:
    """An instruction that only the supervisor may run."""

    def checked() -> int:
        if not cpu.system[0] & 0x20:
            raise Fault(PRIVILEGE)
        return done()

    return checked


def _bits(cpu: M68kCpu, code: Code, place: Operand, load: Callable[[], int] | int) -> Made:
    op, ccr, after = code.words[0], cpu.ccr, code.after
    sort, size = op >> 6 & 3, 4 if place.kind == DN else 1
    fixed, limit = isinstance(load, int), 8 * size - 1
    change = (None, lambda v, bit: v ^ bit, lambda v, bit: v & ~bit, lambda v, bit: v | bit)[sort]
    clocks = 4 * fixed + 4 + clocks_of(place.kind, 1)

    def bit_of(value: int) -> int:
        bit = 1 << ((load if fixed else load()) & limit)
        ccr[0] = ccr[0] & 0x1B | (0 if value & bit else 4)
        return bit

    if change is None:
        read = cpu.operands.load(code, place, size)

        def test() -> int:
            bit_of(read())
            return after

        return test, clocks + (2 if place.kind == DN else 0)
    clocks += 4 if place.kind != DN or sort != 2 else 6
    return cpu.operands.change(code, place, size, lambda value: change(value, bit_of(value))), clocks


def _peripheral(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    """MOVEP: every other byte of a device."""
    op, near, size, after = code.words[0], signed(code.words[1], 16), shape.size, code.after
    d, a, reg, base = cpu.d, cpu.a, op >> 9 & 7, op & 7
    read, write = cpu.operands.bus.read[1], cpu.bus.write[1]

    def to_memory() -> int:
        for index, byte in enumerate((d[reg] & (1 << 8 * size) - 1).to_bytes(size, "big")):
            write(a[base] + near + 2 * index, byte)
        return after

    def from_memory() -> int:
        value = int.from_bytes([read(a[base] + near + 2 * index) for index in range(size)], "big")
        d[reg] = value if size == 4 else d[reg] & 0xFFFF0000 | value
        return after

    return to_memory if op & 0x80 else from_memory, 24 if size == 4 else 16


def _line_0(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    op, size, ccr, d = code.words[0], shape.size, cpu.ccr, cpu.d
    kind, reg = op >> 9 & 7, op >> 9 & 7
    if op & 0x100:
        if not shape.operands:
            return _peripheral(cpu, code, shape)
        return _bits(cpu, code, shape.operands[0], lambda: d[reg])
    if kind == 4:
        return _bits(cpu, code, shape.operands[0], code.words[1])
    test = alu.tester(ccr, size)
    logic = {0: lambda s, v: s | v, 1: lambda s, v: s & v, 5: lambda s, v: s ^ v}
    if not shape.operands:
        return _to_status(cpu, code, shape, logic[kind])
    value, place, after = _immediate(code, size), shape.operands[0], code.after
    long, transfer = size == 4, clocks_of(place.kind, size)
    if kind == 6:
        compare, load = alu.comparer(ccr, size), cpu.operands.load(code, place, size)

        def compared() -> int:
            compare(value, load())
            return after

        return compared, (14 if place.kind == DN else 12) + transfer if long else 8 + transfer
    if kind in logic:
        work = logic[kind]
        made = cpu.operands.change(code, place, size, lambda v: test(work(value, v)))
    else:
        sum_ = alu.adder(ccr, size) if kind == 3 else alu.subtracter(ccr, size)
        made = cpu.operands.change(code, place, size, lambda v: sum_(value, v))
    if place.kind == DN:
        return made, (14 if kind == 1 else 16) if long else 8
    return made, (20 if long else 12) + transfer


def _quick(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    """ADDQ and SUBQ. On an address register they change all of it, and no condition code."""
    op, size, after, a = code.words[0], shape.size, code.after, cpu.a
    count, place = op >> 9 & 7 or 8, shape.operands[0]
    if place.kind == AN:
        reg, step = place.register, -count if op & 0x100 else count

        def step_address() -> int:
            a[reg] = a[reg] + step & WRAP
            return after

        return step_address, 8
    work = (alu.subtracter if op & 0x100 else alu.adder)(cpu.ccr, size)
    made = cpu.operands.change(code, place, size, lambda value: work(count, value))
    if place.kind == DN:
        return made, 8 if size == 4 else 4
    return made, (12 if size == 4 else 8) + clocks_of(place.kind, size)


def _address_sum(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    """ADDA, SUBA and CMPA: with all of an address register, and a word gets its sign first."""
    op, size, after, a = code.words[0], shape.size, code.after, cpu.a
    line, reg, place = op >> 12, op >> 9 & 7, shape.operands[0]
    load = cpu.operands.load(code, place, size)
    compare = alu.comparer(cpu.ccr, 4)

    def whole() -> int:
        value = load()
        return value | 0xFFFF0000 if size == 2 and value & 0x8000 else value

    def add() -> int:
        value = whole()  # may step the same register
        a[reg] = a[reg] + value & WRAP
        return after

    def subtract() -> int:
        value = whole()
        a[reg] = a[reg] - value & WRAP
        return after

    def compared() -> int:
        value = whole()
        compare(value, a[reg])
        return after

    transfer = clocks_of(place.kind, size)
    if line == 11:
        return compared, 6 + transfer
    return add if line == 13 else subtract, (8 if size == 2 or place.kind in _AT_ONCE else 6) + transfer


def _product(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    op, d, ccr, more, after = code.words[0], cpu.d, cpu.ccr, cpu.more, code.after
    reg, is_signed = op >> 9 & 7, bool(op & 0x100)
    load = cpu.operands.load(code, shape.operands[0], 2)

    def multiply() -> int:
        source = load()
        more[0] += alu.multiply_clocks(source, is_signed=is_signed)
        d[reg] = alu.multiply(ccr, source, d[reg], is_signed=is_signed)
        return after

    def divide() -> int:
        source = load()
        if not source:
            raise Fault("exception 5: division by zero")
        more[0] += alu.divide_clocks(source, d[reg], is_signed=is_signed)
        d[reg] = alu.divide(ccr, source, d[reg], is_signed=is_signed)
        return after

    return multiply if op >> 12 == 12 else divide, clocks_of(shape.operands[0].kind, 2)


def _exchange(cpu: M68kCpu, code: Code) -> Made:
    op, d, a, after = code.words[0], cpu.d, cpu.a, code.after
    first, second = op >> 9 & 7, op & 7
    one = a if op & 0xF8 == 0x48 else d
    two = a if op & 8 else d

    def exchange() -> int:
        one[first], two[second] = two[second], one[first]
        return after

    return exchange, 6


def _arithmetic(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    op, size, ccr = code.words[0], shape.size, cpu.ccr
    line, sort, mode = op >> 12, op >> 6 & 7, op >> 3 & 7
    long = size == 4
    if sort in (3, 7):
        return (_product if line in (8, 12) else _address_sum)(cpu, code, shape)
    if sort > 3 and mode < 2:
        kind = PRE if mode else DN
        if line == 11 and mode:
            return _between(cpu, code, size, alu.comparer(ccr, size), POST, keeps=True), 20 if long else 12
        if line in (8, 12) and sort == 4:
            work = (alu.decimal_adder if line == 12 else alu.decimal_subtracter)(ccr)
            return _between(cpu, code, 1, work, kind), 18 if mode else 6
        if line == 12:
            return _exchange(cpu, code)
        if line != 11:
            work = (alu.adder if line == 13 else alu.subtracter)(ccr, size, extended=True)
            return _between(cpu, code, size, work, kind), (30 if long else 18) if mode else 8 if long else 4
    test, place = alu.tester(ccr, size), shape.operands[0]
    work = {
        8: lambda s, v: test(s | v), 12: lambda s, v: test(s & v), 13: alu.adder(ccr, size),
        9: alu.subtracter(ccr, size), 11: alu.comparer(ccr, size),
    }[line]  # fmt: skip
    transfer = clocks_of(place.kind, size)
    if sort < 3:
        slow = long and line != 11 and place.kind in _AT_ONCE
        return _with_register(cpu, code, shape, work, keeps=line == 11), (8 if slow else 6 if long else 4) + transfer
    if line == 11:
        def work(source: int, value: int) -> int:
            return test(source ^ value)

    mine = cpu.operands.load(code, Operand(DN, op >> 9 & 7, 0), size)
    made = cpu.operands.change(code, place, size, lambda value: work(mine(), value))
    if place.kind == DN:
        return made, 8 if long else 4
    return made, (12 if long else 8) + transfer


def _shift(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    op, size, d, more = code.words[0], shape.size, cpu.d, cpu.more
    left = bool(op & 0x100)
    if shape.operands:
        place = shape.operands[0]
        work = alu.shifter(cpu.ccr, 2, _SHIFTS[op >> 9 & 3], left=left)
        made = cpu.operands.change(code, place, 2, lambda value: work(1, value))
        return made, 8 + clocks_of(place.kind, 2)
    work, number = alu.shifter(cpu.ccr, size, _SHIFTS[op >> 3 & 3], left=left), op >> 9 & 7
    place, base = Operand(DN, op & 7, 0), 8 if size == 4 else 6
    if not op & 0x20:
        count = number or 8
        return cpu.operands.change(code, place, size, lambda value: work(count, value)), base + 2 * count

    def by_register(value: int) -> int:
        count = d[number] & 63
        more[0] += 2 * count
        return work(count, value)

    return cpu.operands.change(code, place, size, by_register), base


def _constant(cpu: M68kCpu, code: Code) -> Made:
    """MOVEQ."""
    op, d, ccr, after = code.words[0], cpu.d, cpu.ccr, code.after
    reg, value = op >> 9 & 7, signed(op & 0xFF, 8) & WRAP
    codes = (8 if value >> 31 else 0) | (0 if value else 4)

    def constant() -> int:
        d[reg] = value
        ccr[0] = ccr[0] & 0x10 | codes
        return after

    return constant, 4


def data_operation(cpu: M68kCpu, code: Code, shape: Shape) -> Made:
    line = code.words[0] >> 12
    if line == 0:
        return _line_0(cpu, code, shape)
    if line < 4:
        return _move(cpu, code, shape)
    if line == 5:
        return _quick(cpu, code, shape)
    if line == 7:
        return _constant(cpu, code)
    return _shift(cpu, code, shape) if line == 14 else _arithmetic(cpu, code, shape)
