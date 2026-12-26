"""The frame interrupt (V-Int), for routines that stop until it has come.

On the console it comes at some moment of every frame. Here it comes only where a routine looks for it, so that
the original and a candidate meet it at the same point. A look is a read of the flag that the routine set, by any
of its instructions, while it is not zero and the status register lets the interrupt through. Each V-Int of a run
stays away for a few looks, which find the flag as it was, and comes just before the next one. So a loop around a
look has to turn. Then the handler's work is not run but played back: the flag becomes zero, its counters go up by
one, and the bytes that the vector has for this V-Int are written.

The bus takes a long as two words, and the look is at the one that has the flag, where that is work RAM.

Each V-Int is an event, with the flag's byte, the status and all of work RAM that was written so far, whatever part
of that observers may see. So a wait too many or too few, one for another handler, and work on the wrong side of a
wait all differ. `look` and `take_vint` in `m68k_runner_kit` do the same for C, where each load is a read.

How often a wait looks says nothing of how long the routine takes: turns that found the flag set are told apart.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable, Sequence

from matching.m68k_bus import ADDRESS, PRIVILEGE, RAM_SIZE, RAM_START, Fault
from matching.m68k_ea import Operands
from matching.m68k_spec import VintSpec

if TYPE_CHECKING:
    from matching.m68k_cpu import M68kCpu

VINT = "vint"
LOOKS = (1, 2, 3, 7)  # that a V-Int stays away for. Never none: a loop around the look would not be tried
_LEVEL, _ZERO, _SUPERVISOR = 6, 4, 0x20  # of the interrupt; the condition code Z; in the system byte
Frame = tuple[tuple[int, bytes], ...]  # what one V-Int writes, by offset in work RAM


def played(frames: Sequence[Frame], looks: Sequence[int]) -> list[tuple[int, Frame]]:
    """The V-Ints of a run, each with the looks that it stays away for. There is always one, if only to clear the
    flag. Raises ValueError for one that writes outside of work RAM, or that comes too soon."""
    frames, looks = frames or ((),), looks or LOOKS[:1]
    for at, data in (piece for frame in frames for piece in frame):
        if not 0 <= at <= RAM_SIZE - len(data):
            raise ValueError(f"a V-Int writes {len(data):#x} bytes at {at:#x}, which is not all in work RAM")
    if min(looks) < 1:
        raise ValueError("a V-Int stays away for one look or more")
    return [(looks[min(number, len(looks) - 1)], frame) for number, frame in enumerate(frames)]


class _PolledBus:
    """The bus as the instructions of a routine see it that waits. `place` is that of the one it is for, where
    that is a wait."""

    def __init__(self, vint: FrameInterrupt, place: int | None) -> None:
        bus = vint.cpu.bus
        self.read = {size: self._polled(vint, place, size, bus.read) for size in bus.read}
        self.write = bus.write

    @staticmethod
    def _polled(
        vint: FrameInterrupt, place: int | None, size: int, reads: dict[int, Callable[[int], int]]
    ) -> Callable[[int], int]:
        read, word, flag, is_wide = reads[size], reads[2], vint.flag, size > 1

        def polled(address: int) -> int:
            near = (flag - address) & 0xFFFF
            if near >= size or is_wide and address & 1 or (address + (near & 2)) & ADDRESS < RAM_START:
                return read(address)
            if near < 2:
                vint.look(place)
                return read(address)
            high = word(address)
            vint.look(place)
            return high << 16 | word(address + 2)

        return polled


class FrameInterrupt:
    """`operands` are for an instruction of a routine that waits. After a run, `waited` has the clocks of the turns
    that only found the flag set: the routine's own, and those of its stubs."""

    def __init__(self, cpu: M68kCpu, spec: VintSpec) -> None:
        self.cpu, self.spec, self.flag = cpu, spec, spec.flag & 0xFFFF
        self.waits = frozenset(spec.waits)
        self._elsewhere = Operands(cpu.d, cpu.a, _PolledBus(self, None)) if spec.waits else cpu.operands
        self.reset((), ())

    def operands(self, pc: int) -> Operands:
        if pc not in self.waits:
            return self._elsewhere
        return Operands(self.cpu.d, self.cpu.a, _PolledBus(self, pc))

    def reset(self, frames: Sequence[Frame], looks: Sequence[int]) -> None:
        self._coming = played(frames, looks)[::-1]
        self._away = self._coming[-1][0]
        self._looked: dict[int, tuple[int, int]] = {}  # when each wait last found the flag set
        self.waited = (0, 0)

    def look(self, place: int | None) -> None:
        """What a read of the flag does before it reads."""
        if not self.cpu.bus.ram[self.flag]:
            self._looked.clear()
            return
        if self.cpu.system[0] & 7 >= _LEVEL:
            return
        if place is not None:
            self._turn(place)
        if self._away:
            self._away -= 1
        else:
            self._come()

    def _turn(self, place: int) -> None:
        """All since the same wait found the flag set is a turn of its loop."""
        cpu, (own, stubs) = self.cpu, self.waited
        now = cpu.spent[0] + cpu.more[0] - own, cpu.stub_clocks - stubs
        since = self._looked.get(place, now)
        if now[0] > since[0]:
            self.waited = own + now[0] - since[0], stubs + max(0, now[1] - since[1])
            now = since
        self._looked[place] = now

    def _come(self) -> None:
        cpu, ram, write = self.cpu, self.cpu.bus.ram, self.cpu.bus.write[1]
        cpu.note(VINT, ram[self.flag], is_whole=True)
        write(RAM_START + self.flag, 0)
        for one in self.spec.counters:
            at, wrap = one.addr & 0xFFFF, 1 << 8 * one.size
            value = int.from_bytes(ram[at : at + one.size], "big") + 1
            for offset, byte in enumerate((value % wrap).to_bytes(one.size, "big")):
                write(RAM_START + at + offset, byte)
        for at, data in self._coming[-1][1]:
            for offset, byte in enumerate(data):
                write(RAM_START + at + offset, byte)
        if len(self._coming) > 1:  # the last one repeats
            self._coming.pop()
        self._away = self._coming[-1][0]
        self._looked.clear()

    def wait(self) -> None:
        """What a callee does that sets the status, and looks at the flag until it is zero. Only the supervisor
        may set it."""
        if not self.cpu.system[0] & _SUPERVISOR:
            raise Fault(PRIVILEGE)
        self.cpu.set_sr(self.spec.callee_sr)
        self._looked.clear()
        if self.cpu.bus.ram[self.flag]:
            self._come()
        self.cpu.ccr[0] = _ZERO


def vint_words(spec: VintSpec | None, count: int) -> list[int]:
    """What `take_vint` of the C program has to know, before the `count` V-Ints themselves."""
    if spec is None:
        return [0]
    counters = [number for one in spec.counters for number in (one.addr & 0xFFFF, one.size)]
    return [1, spec.flag & 0xFFFF, int(bool(spec.waits)), spec.callee_sr, len(spec.counters), *counters, count]
