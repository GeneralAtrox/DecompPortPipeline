"""What can be seen of a routine's run, in the form that Mode C compares.

The original runs twice for every vector, with different noise in all that its spec does not declare.
A register that it leaves alone ends with other noise each time, so noise that stays where it was is
shown as one fixed number. Whatever else differs between the two runs is an input that the spec
forgot, and then nothing can be judged.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Sequence

from arch.m68k_flow import M68kFlow
from matching.m68k_bus import ADDRESS, Fault, MdBus
from matching.m68k_cpu import CALL, OBSERVE, M68kCpu
from matching.m68k_spec import NUMBER, REGISTERS, M68kRoutineSpec
from matching.m68k_vectors import JUNK_RAM, OTHER_SP, SENTINEL, ZERO_RAM, Start
from matching.m68k_vint import VINT
from modes.mode_c_vectors import Call, Trace, difference

NOISE = 0xA5A5A5A5
_RAM = "ram"
_WITH_STATE = (OBSERVE, CALL, VINT)  # the other events are transfers with devices
_BYTES = (0xFF, 0xFF00, 0xFF0000, 0xFF000000)
_ALL = tuple(range(16))


@dataclass(frozen=True)
class Moment:
    """An event. An access to a device has only its `numbers`: address, size and value. Others have
    all registers in them, and the system byte. `memory` are bytes of work RAM that changed so far. `at`
    is where it happened, or for a V-Int the byte that said which handler it is for."""

    kind: str
    at: int
    numbers: tuple[int, ...]
    system: int = 0
    memory: Mapping[int, int] = field(default_factory=dict)


@dataclass(frozen=True)
class Run:
    """How a run ended. `memory` are the bytes that the original wrote, or that a candidate changed."""

    registers: tuple[int, ...] = ()
    sr: int = 0
    other_sp: int = 0
    pc: int = 0
    clocks: int = 0  # its own
    callee_clocks: int = 0
    moments: Sequence[Moment] = ()
    memory: Mapping[int, int] = field(default_factory=dict)
    fault: str | None = None
    seen: frozenset[int] = frozenset()
    low: int = 0  # of the stack
    waited: tuple[int, int] = (0, 0)  # clocks beside its own and its callees', in turns that only waited for a V-Int


@dataclass(frozen=True)
class _Mask:
    """For one moment of the original: the noise that stayed in each register, and the bytes shown."""

    kept: tuple[int, ...]
    places: frozenset[int]


@dataclass(frozen=True)
class Reading:
    """How the runs for one vector are to be read, the original's and a candidate's alike."""

    moments: tuple[_Mask, ...]
    final: _Mask
    codes: int  # the condition codes that stayed
    clocks: int  # of the original and its callees, and the turns that it waited
    waited: tuple[int, int]
    inside: range  # the stack that the routine uses while it runs
    dead: range  # and what of it is given back at the end


_NOTHING = _Mask((0,) * 16, frozenset())


def _stayed(starts: Sequence[Start], ends: Sequence[Sequence[int]]) -> tuple[int, ...]:
    """The noise bytes of each register that are what they were, in every run."""
    kept = []
    for number in _ALL:
        noise = starts[0].noise[number]
        if noise:
            changed = 0
            for start, end in zip(starts, ends):
                changed |= start.registers[number] ^ end[number]
            if changed:
                noise &= sum(byte for byte in _BYTES if not changed & byte)
        kept.append(noise)
    return tuple(kept)


class Original:
    """Runs one entry of the original. The instructions are decoded once for all vectors."""

    def __init__(self, rom: bytes, spec: M68kRoutineSpec, entry: int, flow: M68kFlow) -> None:
        self.spec, self.entry, self.blocks = spec, entry, flow.blocks
        self.bus = MdBus(rom)
        shown = [(one.addr, one.addr + one.size) for one in spec.ram_visible] or [(0, 0x10000)]
        self.cpu = M68kCpu(
            self.bus, spec.spans, exits=(SENTINEL, *spec.exit_pcs), observers=spec.observer_pcs,
            stubs=[stub.target for stub in spec.callee_stubs], visible=shown, vint=spec.vint,
        )  # fmt: skip

    def run(self, start: Start) -> Run:
        bus, cpu, fault, clocks = self.bus, self.cpu, None, 0
        bus.reset(ZERO_RAM if start.fill == "zero" else JUNK_RAM, start.scripts)
        for at, data in start.ram:
            bus.load(at, data)
        cpu.d[:], cpu.a[:] = start.registers[:8], start.registers[8:]
        cpu.system[0], cpu.ccr[0], cpu.other_sp[0] = start.sr >> 8, start.sr & 0x1F, OTHER_SP
        cpu.effects = start.effects
        if cpu.vint:
            cpu.vint.reset(start.frames, start.looks)
        try:
            clocks = cpu.run(self.entry)
        except Fault as error:
            fault = str(error)
        moments = [
            Moment(*event) if event[0] in _WITH_STATE else Moment(event[0], 0, event[1])
            for event in bus.events
        ]
        waited = cpu.vint.waited if cpu.vint else (0, 0)
        return Run(
            (*cpu.d, *cpu.a), cpu.sr, cpu.other_sp[0], cpu.exit_pc or 0, clocks - waited[0],
            cpu.stub_clocks - waited[1], moments, bus.written(), fault, frozenset(cpu.seen), cpu.low[0], waited,
        )  # fmt: skip

    def reading(self, starts: Sequence[Start], runs: Sequence[Run]) -> Reading:
        """From the runs of one vector, each with other noise."""
        first, stack = runs[0], self.spec.stack & 0xFFFF
        low = min(run.low for run in runs) & 0xFFFF
        end = first.registers[15] & 0xFFFF
        inside, dead = range(low, stack), range(low, end)
        moments = []
        for events in zip(*(run.moments for run in runs)):
            if events[0].kind not in _WITH_STATE or any(one.kind != events[0].kind for one in events):
                moments.append(_NOTHING)
                continue
            places = frozenset(at for at in events[0].memory if at not in inside)
            moments.append(_Mask(_stayed(starts, [one.numbers for one in events]), places))
        final = _Mask(
            _stayed(starts, [run.registers for run in runs]), frozenset(at for at in first.memory if at not in dead)
        )
        codes = 0x1F & ~self.spec.live_in_ccr_mask
        for start, run in zip(starts, runs):
            codes &= ~(start.sr ^ run.sr)
        clocks = first.clocks + first.callee_clocks
        return Reading(tuple(moments), final, codes, clocks, first.waited, inside, dead)


class Reader:
    """Makes traces of runs, for one spec."""

    def __init__(self, spec: M68kRoutineSpec) -> None:
        self.spec = spec
        everything = {*spec.live_out_regs, *spec.preserved_regs} - {"a7"}
        self.live = [(name, NUMBER[name]) for name in REGISTERS if name in everything]
        self.observed = sorted(NUMBER[name] for name in spec.observer_regs)
        self.read = {
            stub.target: sorted(NUMBER[name] for name in stub.reads) or _ALL for stub in spec.callee_stubs
        }

    @staticmethod
    def _memory(run: Mapping[int, int], places: frozenset[int], hidden: range, start: Start) -> dict:
        found = {(_RAM, at): value for at, value in run.items() if at not in hidden}
        if missing := [at for at in places if (_RAM, at) not in found]:
            image = start.image()  # what the original wrote and the candidate did not change
            found |= {(_RAM, at): image[at] for at in missing}
        return found

    def _call(self, moment: Moment, mask: _Mask, hidden: range, start: Start) -> Call:
        if moment.kind not in _WITH_STATE:
            return Call(moment.kind, moment.numbers)
        chosen = self.observed if moment.kind == OBSERVE else self.read.get(moment.at, _ALL)
        if moment.kind == VINT:
            chosen = ()  # the handler saves them all and looks at none
        numbers = tuple(
            moment.numbers[one] ^ (start.registers[one] ^ NOISE) & mask.kept[one] for one in chosen
        )
        memory = self._memory(moment.memory, mask.places, hidden, start)
        return Call(f"{moment.kind}:{moment.at:#08x}", (*numbers, moment.system), memory)

    def _clocks(self, run: Run, reading: Reading, *, is_original: bool) -> int | str:
        """The kit adds what a body with fixed clocks did not charge. Of the turns that only waited, a candidate may
        charge all or none, and what it called in them is no part of its time."""
        total, (low, high) = run.clocks + run.callee_clocks, self.spec.clocks
        if not is_original:
            own, callees = reading.waited
            total -= callees + (own if total - callees - own == reading.clocks else 0)
            if self.spec.cycles_fixed is not None:
                total = max(total, low)
        if self.spec.is_strict or not low <= total <= high or total & 1:
            return total
        return "within the budget"

    def trace(self, run: Run, start: Start, reading: Reading, blocks: Mapping[int, int] | None = None) -> Trace:
        """`blocks` is given for the original only."""
        if run.fault:
            return Trace(fault=run.fault)
        masks = (*reading.moments, *(_NOTHING,) * (len(run.moments) - len(reading.moments)))
        calls = tuple(self._call(one, mask, reading.inside, start) for one, mask in zip(run.moments, masks))
        kept, top = reading.final.kept, run.registers[15]
        codes = (run.sr ^ (start.sr ^ NOISE) & reading.codes) & self.spec.live_out_ccr_mask
        gone = top - start.registers[15]
        kind = {4: "rts", 6: "rte"}.get(gone, "lost") if run.pc & ADDRESS == SENTINEL else "jmp"
        extra = [
            *((name, run.registers[one] ^ (start.registers[one] ^ NOISE) & kept[one]) for name, one in self.live),
            ("a7", top), ("other_sp", run.other_sp), ("sr_sys", run.sr >> 8), ("ccr", codes),
            ("exit_kind", kind), ("exit_pc", run.pc & ADDRESS),
            ("cycles", self._clocks(run, reading, is_original=blocks is not None)),
        ]  # fmt: skip
        return Trace(
            writes=self._memory(run.memory, reading.final.places, reading.dead, start),
            calls=calls, extra=tuple(extra),
            blocks=frozenset(blocks[at] for at in run.seen if at in blocks) if blocks else frozenset(),
        )  # fmt: skip


def explained(wanted: Trace, seen: Trace) -> str | None:
    """`difference`, with only what differs where that is the state at the end."""
    text = difference(wanted, seen)
    if text is None or not text.startswith("state "):
        return text
    ours, theirs = dict(wanted.extra), dict(seen.extra)
    parts = [
        f"{name} is {_shown(theirs[name])}, not {_shown(value)}"
        for name, value in ours.items() if theirs[name] != value
    ]  # fmt: skip
    return "at the end " + "; ".join(parts)


def _shown(value: int | str) -> str:
    return value if isinstance(value, str) else f"{value:#x}"
