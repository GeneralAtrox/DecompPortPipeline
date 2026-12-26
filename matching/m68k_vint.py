"""The frame interrupt (V-Int), for routines that stop until it has come.

On the console it comes at some moment of every frame. Here it comes only where a routine waits for it, so that
the original and a candidate meet it at the same point: when the flag that the routine set is looked at, is not
zero, and the status register lets the interrupt through. Then the handler's work is not run but played back. The
flag becomes zero, its counters go up by one, and the bytes that the vector has for this V-Int are written.

Each is an event, with the flag's byte, the status and all of work RAM that was written so far, whatever part of
that observers may see. So a wait too many or too few, one for another handler, and work on the wrong side of a wait
all differ. `take_vint` in `m68k_runner_kit` does the same for C, where any load of the flag waits.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable, Sequence

from matching.m68k_bus import ADDRESS, RAM_START
from matching.m68k_ea import Operands
from matching.m68k_spec import VintSpec

if TYPE_CHECKING:
    from matching.m68k_cpu import M68kCpu

VINT = "vint"
_LEVEL, _ZERO = 6, 4  # of the interrupt; the condition code Z
Frame = tuple[tuple[int, bytes], ...]  # what one V-Int writes, by offset in work RAM


class _PolledBus:
    """The bus as an instruction sees it that waits: what reads the flag lets the interrupt in first."""

    def __init__(self, vint: FrameInterrupt) -> None:
        bus = vint.cpu.bus
        self.read = {size: self._polled(vint, size, read) for size, read in bus.read.items()}
        self.write = bus.write

    @staticmethod
    def _polled(vint: FrameInterrupt, size: int, read: Callable[[int], int]) -> Callable[[int], int]:
        def polled(address: int) -> int:
            if address & ADDRESS >= RAM_START and (vint.flag - address) & 0xFFFF < size:
                vint.come()
            return read(address)

        return polled


class FrameInterrupt:
    """`operands` are for the instructions that wait. `frames` are the V-Ints of a run; the last one repeats."""

    def __init__(self, cpu: M68kCpu, spec: VintSpec) -> None:
        self.cpu, self.spec, self.flag = cpu, spec, spec.flag & 0xFFFF
        self.waits, self.callees = frozenset(spec.waits), frozenset(spec.callees)
        self.frames: Sequence[Frame] = ((),)
        self.taken = 0
        self.operands = Operands(cpu.d, cpu.a, _PolledBus(self))

    def reset(self, frames: Sequence[Frame]) -> None:
        self.frames, self.taken = frames, 0

    def come(self) -> None:
        cpu, ram, write = self.cpu, self.cpu.bus.ram, self.cpu.bus.write[1]
        if not ram[self.flag] or cpu.system[0] & 7 >= _LEVEL:
            return
        cpu.note(VINT, ram[self.flag], is_whole=True)
        write(RAM_START + self.flag, 0)
        for one in self.spec.counters:
            at, wrap = one.addr & 0xFFFF, 1 << 8 * one.size
            value = int.from_bytes(ram[at : at + one.size], "big") + 1
            for offset, byte in enumerate((value % wrap).to_bytes(one.size, "big")):
                write(RAM_START + at + offset, byte)
        for at, data in self.frames[min(self.taken, len(self.frames) - 1)]:
            for offset, byte in enumerate(data):
                write(RAM_START + at + offset, byte)
        self.taken += 1

    def wait(self) -> None:
        """What a callee does that sets the status, and looks at the flag until it is zero."""
        self.cpu.set_sr(self.spec.callee_sr)
        self.come()
        self.cpu.ccr[0] = _ZERO


def vint_words(spec: VintSpec | None, frames: Sequence[Frame]) -> list[int]:
    """What `take_vint` of the C program has to know, before the frames themselves."""
    if spec is None:
        return [0]
    counters = [number for one in spec.counters for number in (one.addr & 0xFFFF, one.size)]
    return [1, spec.flag & 0xFFFF, int(bool(spec.waits)), spec.callee_sr, len(spec.counters), *counters, len(frames)]
