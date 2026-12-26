"""An MC68000 that counts clocks, for running a routine of a Mega Drive cartridge from outside.

It is a model in Python and starts nothing. Each instruction is decoded once into a function that does
it and gives the next address, so a routine that runs for many inputs is decoded a single time.

The clocks are those of Motorola's tables, with the real ones for MUL and DIV. The two clocks that
BCHG, BCLR and BSET save on the low half of a register are not: the tables give the most they take,
and PortPipeline charges that too.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping, Sequence

from arch.m68k_decode import shape_of
from matching.m68k_bus import ADDRESS, Fault, MdBus
from matching.m68k_control import control_operation
from matching.m68k_ea import WRAP, Code, Operands
from matching.m68k_ops import data_operation
from matching.m68k_spec import VintSpec
from matching.m68k_vint import FrameInterrupt

MAX_STEPS = 65_536
SUPERVISOR = 0x20
OBSERVE, CALL = "observe", "call"
Operation = tuple[Callable[[], int], int]  # does the instruction and gives the next address; its clocks


def _may_push(op: int) -> bool:
    """False only where the stack pointer surely does not go down."""
    return op & 0x3F in (0x0F, 0x27) or op >> 9 & 7 == 7 or op >> 8 in (0x48, 0x4E, 0x61)


class _Left(Exception):
    """Control reached an address at which the routine is over."""


@dataclass(frozen=True)
class Effect:
    """What a subroutine does that is not run: (register 0 to 15, its bits, their value), bytes that it
    writes, and how long it takes with its return. One that `waits` is over when a V-Int has come."""

    registers: tuple[tuple[int, int, int], ...] = ()
    memory: tuple[tuple[int, bytes], ...] = ()
    clocks: int = 0
    waits: bool = False
    ccr: int | None = None


@dataclass
class EffectStream:
    """Materialize only ordinals reached by the original. The harness replays this exact prefix."""

    make: Callable[[int], Effect]
    calls: list[Effect] = field(default_factory=list)

    def at(self, ordinal: int) -> Effect:
        while len(self.calls) <= ordinal:
            self.calls.append(self.make(len(self.calls)))
        return self.calls[ordinal]


class M68kCpu:
    """`d`, `a`, `ccr` and `system` keep their identity, since decoded instructions hold them.

    `spans` are the routine's own (first address, end). Control may leave them only to `exits`, and to
    `stubs`: subroutines of which only the effect counts. Before an instruction at one of `observers`
    the registers are noted, and at each event the bytes that were written in `visible`. A V-Int comes
    only as `vint` says, and never without it."""

    def __init__(
        self,
        bus: MdBus,
        spans: Sequence[tuple[int, int]],
        *,
        exits: Iterable[int] = (),
        observers: Iterable[int] = (),
        stubs: Iterable[int] = (),
        visible: Sequence[tuple[int, int]] = (),
        vint: VintSpec | None = None,
    ) -> None:
        self.bus, self.spans, self.observers = bus, tuple(spans), frozenset(observers)
        self.d, self.a = [0] * 8, [0] * 8
        self.ccr, self.system = [0], [SUPERVISOR]
        self.other_sp = [0]
        self.spent = [0]  # clocks of the instructions so far, with those of the one that runs
        self.more = [0]  # and what depends on the operands
        self.stub_clocks = 0
        self.low = [0]  # the lowest that the stack pointer was
        self.exit_pc: int | None = None
        self.effects: Mapping[int, EffectStream] = {}
        self._ordinals: dict[int, int] = {}
        self.seen: set[int] = set()
        self.operands = Operands(self.d, self.a, bus)
        self.vint = FrameInterrupt(self, vint) if vint else None
        self._shown = bytearray(0x10000)
        for first, end in visible:
            self._shown[first & 0xFFFF : (first & 0xFFFF) + end - first] = b"\1" * (end - first)
        self._operations: dict[int, Operation] = {at: self._leaver(at) for at in exits}
        self._operations |= {at: self._stub(at) for at in stubs}

    @property
    def sr(self) -> int:
        return self.system[0] << 8 | self.ccr[0]

    def set_sr(self, value: int) -> None:
        """The two stack pointers change places when the mode does."""
        system = value >> 8 & 0xA7
        if (system ^ self.system[0]) & SUPERVISOR:
            self.a[7], self.other_sp[0] = self.other_sp[0], self.a[7]
        self.system[0], self.ccr[0] = system, value & 0x1F

    def note(self, kind: str, at: int, *, is_whole: bool = False) -> None:
        ram, shown = self.bus.ram, self._shown
        memory = {place: ram[place] for place in self.bus.dirty if is_whole or shown[place]}
        self.bus.events.append((kind, at, (*self.d, *self.a), self.system[0], memory))

    def _leaver(self, at: int) -> Operation:
        def leave() -> int:
            self.exit_pc = at
            raise _Left

        return leave, 0

    def _stub(self, at: int) -> Operation:
        d, a, bus = self.d, self.a, self.bus

        def stand_in() -> int:
            back = bus.read[4](a[7])
            a[7] = a[7] + 4 & WRAP
            self.note(CALL, at)
            ordinal = self._ordinals.get(at, 0)
            self._ordinals[at] = ordinal + 1
            effect = self.effects[at].at(ordinal) if at in self.effects else Effect()
            if effect.ccr is not None:
                self.ccr[0] = effect.ccr
            for number, bits, value in effect.registers:
                bank, number = (d, number) if number < 8 else (a, number - 8)
                bank[number] = bank[number] & ~bits | value
            for address, data in effect.memory:
                for offset, byte in enumerate(data):
                    bus.write[1](address + offset, byte)
            if effect.waits:
                self.vint.wait()
            self.stub_clocks += effect.clocks
            return back & ADDRESS

        return stand_in, 0

    def _decode(self, pc: int) -> Operation:
        if not any(first <= pc < end for first, end in self.spans):
            raise Fault(f"control left the routine for {pc:#08x}, which is no declared exit or callee")
        if pc & 1:
            raise Fault(f"address error: instruction at odd address {pc:#08x}")
        op = self.bus.read[2](pc)
        shape = shape_of(op)
        if shape is None:
            raise Fault(f"illegal instruction {op:#06x} at {pc:#08x}")
        words = [op, *(self.bus.read[2](pc + 2 * index) for index in range(1, shape.words))]
        code = Code(pc, words, pc + 2 * shape.words)
        make = control_operation if op >> 12 in (4, 5, 6) else data_operation
        plain = self.operands
        if self.vint:
            self.operands = self.vint.operands(pc)
        done, clocks = make(self, code, shape) or data_operation(self, code, shape)
        self.operands = plain
        if _may_push(op):
            done = self._pushing(done)
        if pc not in self.observers:
            return done, clocks

        def watched() -> int:
            self.note(OBSERVE, pc)
            return done()

        return watched, clocks

    def _pushing(self, done: Callable[[], int]) -> Callable[[], int]:
        a, low = self.a, self.low

        def pushing() -> int:
            after = done()
            if a[7] < low[0]:
                low[0] = a[7]
            return after

        return pushing

    def run(self, pc: int, max_steps: int = MAX_STEPS) -> int:
        """From `pc` to one of the exits, which `exit_pc` then has. Returns the routine's own clocks,
        without those of its stubs. Raises Fault if it does not come to an exit."""
        operations, seen, spent = self._operations, self.seen, self.spent
        self.exit_pc, self.stub_clocks, self.more[0], self.low[0] = None, 0, 0, self.a[7]
        seen.clear()
        self._ordinals.clear()
        spent[0] = 0
        try:
            for _ in range(max_steps):
                operation = operations.get(pc)
                if operation is None:
                    operation = operations[pc] = self._decode(pc)
                seen.add(pc)
                spent[0] += operation[1]
                pc = operation[0]()
        except _Left:
            return spent[0] + self.more[0]
        raise Fault(f"no end after {max_steps} instructions")
