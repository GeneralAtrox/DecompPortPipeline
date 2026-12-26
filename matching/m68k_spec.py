"""What `dp.py m68k-verify` has to know of a routine: where it is, what it reads, what its callers and
its observers see, and what it calls. A JSON file holds it; numbers may be written as "0x1234".

A spec belongs to a game's workspace, never to this repository. What it leaves out is not guessed: the
original is run with other values in everything that is undeclared, and must not take notice.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any, Literal

from core.codec import Record, load_json_file, require

REGISTERS = (*(f"d{number}" for number in range(8)), *(f"a{number}" for number in range(8)))
NUMBER = {name: number for number, name in enumerate(REGISTERS)}
FIELD_CLOCKS = 262 * 488  # of the shorter television field: the kit accepts no routine that is longer
RETURN_CLOCKS = 16
FIRST_CODE = 0x200
MOST_POLLED = 62  # words of devices: the runner has room for 64, and two answer without a script
MOST_FRAMES = 64
_SIZES = (1, 2, 4)
_HEX = re.compile(r"-?0[xX][0-9a-fA-F]+")


def _ram(address: int, size: int, what: str) -> None:
    at = address & 0xFFFFFF
    require(-0x8000 <= address <= 0xFFFFFFFF and at >= 0xE00000, f"{what} {address:#x} is not in work RAM")
    require(0 < size and (at & 0xFFFF) + size <= 0x10000, f"{what} {address:#x} runs past work RAM")


def _registers(names: tuple[str, ...], what: str) -> None:
    require(set(names) <= set(REGISTERS), f"{what}: only {REGISTERS[0]} to {REGISTERS[-1]} are registers")


@dataclass(frozen=True, kw_only=True)
class _Values(Record):
    """One of `values`, or anything from `low` to `high`, which may be negative, in steps of `align`."""

    low: int | None = None
    high: int | None = None
    values: tuple[int, ...] = ()
    align: int = 1

    def __post_init__(self) -> None:
        require(self.align >= 1, "align must be 1 or more")
        bounded = self.low is not None or self.high is not None
        require(not (self.values and bounded), "give either values, or low and high")
        require((self.low is None) == (self.high is None), "low and high belong together")
        require(self.low is None or self.low <= self.high, "low is above high")


@dataclass(frozen=True, kw_only=True)
class RegInputSpec(_Values):
    """A register that the routine reads, and how much of it. The bits above `bits` are noise."""

    reg: str
    bits: int = 32

    def __post_init__(self) -> None:
        super().__post_init__()
        _registers((self.reg,), "reg")
        require(self.reg != "a7", "a7 is the stack, which every run sets up")
        require(self.bits in (8, 16, 32), "bits must be 8, 16 or 32")


@dataclass(frozen=True, kw_only=True)
class RamFieldSpec(_Values):
    """`count` big-endian numbers of `size` bytes, one after the other."""

    addr: int
    size: int = 1
    count: int = 1

    def __post_init__(self) -> None:
        super().__post_init__()
        require(self.size in _SIZES and self.count >= 1, "size must be 1, 2 or 4, and count 1 or more")
        _ram(self.addr, self.size * self.count, "field")


@dataclass(frozen=True, kw_only=True)
class PtrBindingSpec(Record):
    """A register, or `bits` of work RAM at `addr`, that points to one of `count` things from `base`."""

    base: int
    reg: str | None = None
    addr: int | None = None
    bits: int = 32
    stride: int = 2
    count: int = 1

    def __post_init__(self) -> None:
        require((self.reg is None) != (self.addr is None), "a pointer is in a reg or at an addr")
        require(self.count >= 1 and self.bits in (16, 32), "count must be 1 or more, and bits 16 or 32")
        if self.reg is not None:
            _registers((self.reg,), "reg")
            require(self.reg != "a7", "a7 is the stack, which every run sets up")
        else:
            _ram(self.addr, self.bits // 8, "pointer")


@dataclass(frozen=True, kw_only=True)
class MmioScriptSpec(Record):
    """What reads of a device's word give: `busy` for none to `max_polls` reads, then one of `ready`."""

    addr: int
    ready: tuple[int, ...]
    busy: int = 0
    max_polls: int = 0

    def __post_init__(self) -> None:
        require(0xA00000 <= self.addr < 0xE00000 and not self.addr & 1, f"{self.addr:#x} is no device's word")
        require(bool(self.ready) and 0 <= self.max_polls <= 64, "give a ready value, and at most 64 polls")
        require(all(0 <= value <= 0xFFFF for value in (*self.ready, self.busy)), "a device gives words")


@dataclass(frozen=True, kw_only=True)
class CalleeStubSpec(Record):
    """A subroutine that is not run. `regs` and `ram` are what it leaves behind, and `cycles` what it
    takes with its return. `reads` are the registers that it looks at; none named means all."""

    target: int
    regs: tuple[RegInputSpec, ...] = ()
    ram: tuple[RamFieldSpec, ...] = ()
    reads: tuple[str, ...] = ()
    cycles: int = RETURN_CLOCKS

    def __post_init__(self) -> None:
        _registers(self.reads, "reads")
        require(0 <= self.target <= 0xFFFFFF and not self.target & 1, "a callee is at an even address")
        require(self.cycles >= RETURN_CLOCKS and not self.cycles & 1, "a callee's cycles are even, 16 or more")


@dataclass(frozen=True, kw_only=True)
class RangeSpec(Record):
    addr: int
    size: int


@dataclass(frozen=True, kw_only=True)
class VintSpec(Record):
    """The frame interrupt, for a routine that sets `flag` and stops until the handler has cleared it. It comes in
    the callees that wait, which leave with the status `callee_sr`, and in a routine that waits itself: `waits` are
    the instructions that look at the flag in a loop. There every read of the flag counts, so C has to read it as
    often as the original does. A V-Int comes after a few reads, and the turns until then are not in the routine's
    cycles: C may charge what the original takes for them, or nothing.

    The first V-Ints of a run, 0 to `max_frames` of them, write `ram`, with new values each time, and all later ones
    `ram` and then `last`: what ends a loop goes there. `counters` go up by one each time.
    What else of the handler's work the routine reads has to be here, since nothing can tell that it is missing."""

    flag: int = 0xFFFFF62A
    waits: tuple[int, ...] = ()
    callees: tuple[int, ...] = ()
    callee_sr: int = 0x2300
    ram: tuple[RamFieldSpec, ...] = ()
    last: tuple[RamFieldSpec, ...] = ()
    counters: tuple[RangeSpec, ...] = ()
    max_frames: int = 0

    def __post_init__(self) -> None:
        _ram(self.flag, 1, "flag")
        require(bool(self.waits or self.callees), "a V-Int needs an instruction or a callee that waits for it")
        for places in (self.waits, self.callees):
            require(len(set(places)) == len(places), "a place that waits is given twice")
        require(not self.callee_sr & ~0xA700 and bool(self.callee_sr & 0x2000), "callee_sr is no supervisor's")
        require(self.callee_sr >> 8 & 7 < 6, "callee_sr keeps the V-Int out, so that the callee never ends")
        require(0 <= self.max_frames <= MOST_FRAMES, f"max_frames is not within 0..{MOST_FRAMES}")
        for one in self.counters:
            _ram(one.addr, one.size, "counter")
            require(one.size in _SIZES, "a counter has 1, 2 or 4 bytes")
        sizes = [(one.addr, one.size * one.count) for one in (*self.ram, *self.last)]
        sizes += [(one.addr, one.size) for one in self.counters]
        require(all((self.flag - at) & 0xFFFF >= size for at, size in sizes), "the V-Int itself clears the flag")


@dataclass(frozen=True, kw_only=True)
class M68kRoutineSpec(Record):
    """`span_va` and `span_bytes` are what the manifest gives to the routine, `extra_spans` code of its
    own that lies elsewhere. No `ram_visible` means that an observer or a callee may see all of RAM."""

    symbol: str
    entries: tuple[int, ...]
    span_va: int
    span_bytes: int
    extra_spans: tuple[RangeSpec, ...] = ()
    observer_pcs: tuple[int, ...] = ()
    observer_regs: tuple[str, ...] = REGISTERS
    exit_pcs: tuple[int, ...] = ()
    live_in_regs: tuple[RegInputSpec, ...] = ()
    live_in_ccr_mask: int = 0
    live_out_regs: tuple[str, ...] = REGISTERS
    preserved_regs: tuple[str, ...] = ()
    live_out_ccr_mask: int = 0x1F
    entry_mode: Literal["jsr", "rte"] = "jsr"
    initial_sr: int = 0x2000
    stack: int = 0xFFFFFE00
    ram_inputs: tuple[RamFieldSpec, ...] = ()
    pointer_bindings: tuple[PtrBindingSpec, ...] = ()
    mmio_scripts: tuple[MmioScriptSpec, ...] = ()
    callee_stubs: tuple[CalleeStubSpec, ...] = ()
    ram_visible: tuple[RangeSpec, ...] = ()
    cycles_fixed: int | None = None
    cycles_min: int | None = None
    cycles_max: int | None = None
    strict_cycles: bool | None = None
    defer_vint: bool = False
    device: bool = False
    vint: VintSpec | None = None

    def __post_init__(self) -> None:
        require(bool(re.fullmatch(r"[A-Za-z]\w*", self.symbol)), f"{self.symbol!r} is no name for a function")
        require(self.span_va >= FIRST_CODE and not self.span_va & 1, "span_va is not where code can be")
        require(self.span_bytes >= 2 and not self.span_bytes & 1, "span_bytes is not a routine's length")
        require(all(one.size >= 2 and not (one.addr | one.size) & 1 for one in self.extra_spans), "odd extra span")
        for name, places in (("entry", self.entries), ("observer", self.observer_pcs)):
            require(all(self.holds(place) for place in places), f"an {name} is outside of the routine")
            require(len(set(places)) == len(places), f"an {name} is given twice")
        require(bool(self.entries), "a routine has an entry")
        targets = [stub.target for stub in self.callee_stubs]
        outside = (*targets, *self.exit_pcs)
        require(not any(self.holds(place) for place in outside), "a callee or an exit is inside the routine")
        require(len(set(outside)) == len(outside), "a callee or an exit is given twice")
        read = [one.reg for one in (*self.live_in_regs, *self.pointer_bindings) if one.reg]
        require(len(set(read)) == len(read), "a register is given twice")
        polled = [script.addr for script in self.mmio_scripts]
        require(len(set(polled)) == len(polled), "a device's word is given twice")
        require(len(polled) <= MOST_POLLED, f"{len(polled)} words of devices, and at most {MOST_POLLED} can be scripted")
        for name in ("observer_regs", "live_out_regs", "preserved_regs"):
            _registers(getattr(self, name), name)
        for name in ("live_in_ccr_mask", "live_out_ccr_mask"):
            require(0 <= getattr(self, name) <= 0x1F, f"{name} has five bits")
        require(not self.initial_sr & ~0xA700 and bool(self.initial_sr & 0x2000), "initial_sr is no supervisor's")
        require(not self.stack & 1, "the stack is even")
        _ram(self.stack - 0x100, 0x106, "stack")
        for one in self.ram_visible:
            _ram(one.addr, one.size, "visible range")
        if self.vint:
            require((self.vint.flag - self.stack + 0x100) & 0xFFFF >= 0x106, "the flag of the V-Int is in the stack")
            require(all(map(self.holds, self.vint.waits)), "a wait for the V-Int is outside of the routine")
            require(set(self.vint.callees) <= set(targets), "a callee that waits for the V-Int has no stub")
            require(not self.defer_vint, "defer_vint keeps the V-Int out until the routine is over: it cannot wait for one")
        self._check_clocks()

    def _check_clocks(self) -> None:
        ranged = self.cycles_min is not None and self.cycles_max is not None
        partly = self.cycles_min is not None or self.cycles_max is not None
        require(partly == ranged and ranged != (self.cycles_fixed is not None),
                "give either cycles_fixed, or cycles_min and cycles_max")  # fmt: skip
        low, high = self.clocks
        require(not (low | high) & 1, "every MC68000 instruction takes an even number of cycles")
        require(RETURN_CLOCKS <= low <= high <= FIELD_CLOCKS,
                f"cycles {low}..{high} are outside of {RETURN_CLOCKS}..{FIELD_CLOCKS}")  # fmt: skip
        require(not ranged or low < high, "cycles_min and cycles_max are the same: give cycles_fixed")

    @property
    def clocks(self) -> tuple[int, int]:
        """The least and the most that the manifest allows."""
        if self.cycles_fixed is not None:
            return self.cycles_fixed, self.cycles_fixed
        return self.cycles_min, self.cycles_max

    @property
    def is_strict(self) -> bool:
        """Whether each run has to take as long as the original. It must where the kit may run the
        original instead, since the two would part otherwise."""
        return not self.defer_vint if self.strict_cycles is None else self.strict_cycles

    @property
    def spans(self) -> tuple[tuple[int, int], ...]:
        return (
            (self.span_va, self.span_va + self.span_bytes),
            *((one.addr, one.addr + one.size) for one in self.extra_spans),
        )

    def holds(self, place: int) -> bool:
        return not place & 1 and any(first <= place < end for first, end in self.spans)

    @property
    def defines(self) -> dict[str, int]:
        """The notes that the kit's manifest has on the routine, which come before its source."""
        low, high = self.clocks
        clocks = {"CYCLES": low} if self.cycles_fixed is not None else {"CYCLES_MIN": low, "CYCLES_MAX": high}
        flags = {"DEFER_VINT": int(self.defer_vint), "DEVICE": int(self.device)}
        return {f"{self.symbol}_{name}": value
                for name, value in ({"BYTES": self.span_bytes} | clocks | flags).items()}  # fmt: skip


def _numbers(data: Any) -> Any:
    if isinstance(data, str) and _HEX.fullmatch(data):
        return int(data, 16)
    if isinstance(data, list):
        return [_numbers(item) for item in data]
    return {key: _numbers(item) for key, item in data.items()} if isinstance(data, dict) else data


def parse_spec(data: Any) -> M68kRoutineSpec:
    return M68kRoutineSpec.from_json(_numbers(data))


def load_spec(path: str | os.PathLike[str]) -> M68kRoutineSpec:
    """Raises SchemaError, with the field that is wrong."""
    return parse_spec(load_json_file(path))
