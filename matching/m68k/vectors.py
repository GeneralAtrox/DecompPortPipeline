"""The inputs that a routine is tried with: 48 that a worker may see and 48 that it never does, for
each entry, and the machine that each of them starts with.

Every value that the spec gives a list for comes up in each set. The others are edges, where signs,
carries and limits turn, for half of the vectors, and random numbers for the rest. In a few vectors
all inputs go together, since inputs of their own are never all zero, equal, or each other's opposite.
"""
from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from functools import partial
from math import gcd
from typing import Any, Iterator, Literal, Mapping

from matching.m68k.bus import STEADY, Script
from matching.m68k.cpu import Effect, EffectStream
from matching.m68k.spec import NUMBER, CalleeStubSpec, M68kRoutineSpec, RamFieldSpec, RegInputSpec, VintSpec
from matching.m68k.vint import LOOKS, Frame
from modes.mode_c.vectors import SET_SIZE, Vector, junk

SENTINEL = 0x00FF0000  # where a routine returns to
DEV_SEED, HIDDEN_SEED = "m68k_c:dev:1", "m68k_c:hidden:1"
OTHER_SP = 0x00FFFC00
_EDGES = (
    0, 1, 2, 3, 0x0F, 0x10, 0x1F, 0x20, 0x3F, 0x40, 0x5F, 0x60, 0x61, 0x7F, 0x80, 0xFF, 0x100, 0x1BF, 0x1C0,
    0x1FF, 0x200, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, -1, -2, -0x20, -0x21, -0x60,
    -0x80, -0x81, -0x100, -0x8000,
)  # fmt: skip
_ZERO, _EQUAL, _OPPOSITE = 0, 2, 4  # the vectors whose inputs go together
_NOISE = 72  # bytes: four for each register, and some for the status
JUNK_RAM = junk(0x10000)
ZERO_RAM = bytes(0x10000)


@dataclass(frozen=True)
class Start:
    """The machine before a run. `noise` has the bits of each register that no input says; `ram` are
    pieces of work RAM, by offset, over what the fill has there."""

    registers: tuple[int, ...]
    noise: tuple[int, ...]
    sr: int
    ram: tuple[tuple[int, bytes], ...]
    scripts: Mapping[int, Script]
    effects: Mapping[int, EffectStream]
    fill: Literal["zero", "junk"]
    frames: tuple[Frame, ...] = ()
    looks: tuple[int, ...] = ()  # for each of `frames`, how many find the flag set before it comes

    def image(self) -> bytearray:
        image = bytearray(ZERO_RAM if self.fill == "zero" else JUNK_RAM)
        for at, data in self.ram:
            image[at : at + len(data)] = data
        return image


def _random(*parts: object) -> random.Random:
    return random.Random(hashlib.shake_256("|".join(map(str, parts)).encode()).digest(16))


def _inputs(spec: M68kRoutineSpec) -> Iterator[tuple[str, Any]]:
    """What a vector's arguments are, in their order. The noise is the last one."""
    yield from (("register", one) for one in spec.live_in_regs)
    yield from (("field", one) for one in spec.ram_inputs)
    yield from (("pointer", one) for one in spec.pointer_bindings)
    yield from (("script", one) for one in spec.mmio_scripts)
    for stub in spec.callee_stubs:
        yield from (("result", (stub.target, one)) for one in stub.regs)
        yield from (("output", (stub.target, one)) for one in stub.ram)
    if spec.vint:
        yield "frames", spec.vint


def _turn(choices: range | tuple[int, ...], index: int, *seed: object) -> int:
    """Each choice once before any comes again, in an order that differs from input to input."""
    size = min(len(choices), 4 * SET_SIZE)
    order = _random(*seed, "turn", index // size).sample(choices, size)
    return order[index % size]


def _limits(one: RegInputSpec | RamFieldSpec, bits: int) -> tuple[int, int]:
    return (0, (1 << bits) - 1) if one.low is None else (one.low, one.high)


def _edges(one: RegInputSpec | RamFieldSpec, bits: int) -> tuple[int, ...]:
    low, high = _limits(one, bits)
    known = {low, low + one.align, high, high - one.align}
    known |= {edge for edge in _EDGES} | {edge + (1 << bits) for edge in _EDGES if edge < 0}
    return tuple(sorted({edge - (edge - low) % one.align for edge in known if low <= edge <= high}))


def _number(one: RegInputSpec | RamFieldSpec, bits: int, index: int, *seed: object) -> int:
    mask = (1 << bits) - 1
    if one.values:
        return _turn(one.values, index, *seed) & mask
    if index % 2 == 0:
        return _turn(_edges(one, bits), index // 2, *seed) & mask
    low, high = _limits(one, bits)
    chance = _random(*seed, index)
    return low + one.align * chance.randrange((high - low) // one.align + 1) & mask


def _together(one: RegInputSpec | RamFieldSpec, bits: int, index: int, place: int, seed: str) -> int:
    """The number that all inputs have in this vector, as near as the limits of this one allow."""
    number = 0 if index == _ZERO else _random(seed, index, "together").randrange(1, 0x8000)
    number = -number if index == _OPPOSITE and place % 2 else number
    low, high = _limits(one, bits)
    number &= (1 << bits) - 1
    if not low <= number <= high:
        number = low + (number - low) % (high - low + 1)
    return number - (number - low) % one.align


def _field(one: RamFieldSpec, index: int, *seed: object) -> bytes:
    bits = 8 * one.size
    if one.count == 1:
        return _number(one, bits, index, *seed).to_bytes(one.size, "big")
    chance, (low, high) = _random(*seed, index), _limits(one, bits)
    choices, edges = one.values, _edges(one, bits) if not one.values else ()
    found = bytearray()
    for _ in range(one.count):
        if choices or chance.random() < 0.25:
            value = chance.choice(choices or edges)
        else:
            value = low + one.align * chance.randrange((high - low) // one.align + 1)
        found += (value & (1 << bits) - 1).to_bytes(one.size, "big")
    return bytes(found)


def _written(vint: VintSpec, count: int) -> list[tuple[RamFieldSpec, ...]]:
    """The fields that each V-Int of a run writes, with `count` of them before the last kind."""
    return [vint.ram] * count + [(*vint.ram, *vint.last)]


def _frames(vint: VintSpec, index: int, *seed: object) -> bytes:
    """How many V-Ints come before the last kind, the looks that each stays away for, and all that they write. Each
    field has its own seed every time."""
    count = _turn(range(vint.max_frames + 1), index, *seed, "frames")
    parts = [bytes([count, *(_turn(LOOKS, index, *seed, number, "looks") for number in range(count + 1))])]
    for number, fields in enumerate(_written(vint, count), 1):
        parts += [_argument("field", one, index, *seed[:-1], number << 16 | seed[-1] << 8 | place)
                  for place, one in enumerate(fields)]  # fmt: skip
    return b"".join(parts)


def _frames_of(vint: VintSpec, data: bytes) -> tuple[tuple[Frame, ...], tuple[int, ...]]:
    """The V-Ints, and the looks of each."""
    found, first = [], 2 + data[0]
    at = first
    for fields in _written(vint, data[0]):
        frame = []
        for one in fields:
            size = one.size * one.count
            frame.append((one.addr & 0xFFFF, data[at : at + size]))
            at += size
        found.append(tuple(frame))
    return tuple(found), tuple(data[1:first])


def _argument(kind: str, one: Any, index: int, *seed: object) -> int | bytes:
    if kind in ("register", "field") and not one.values and index in (_ZERO, _EQUAL, _OPPOSITE):
        bits = one.bits if kind == "register" else 8 * one.size
        number = _together(one, bits, index, seed[-1], seed[0]) & ((1 << bits) - 1)
        return number if kind == "register" else number.to_bytes(one.size, "big") * one.count
    if kind == "register":
        return _number(one, one.bits, index, *seed)
    if kind == "field":
        return _field(one, index, *seed)
    if kind == "pointer":
        return one.base + one.stride * _turn(range(one.count), index, *seed) & (1 << one.bits) - 1
    if kind == "frames":
        return _frames(one, index, *seed)
    if kind == "script":
        polls = _turn(range(one.max_polls + 1), index, *seed, "polls")
        return polls << 16 | _turn(one.ready, index, *seed, "ready")
    return _argument("register" if kind == "result" else "field", one[1], index, *seed)


def synthesize_m68k_vectors(spec: M68kRoutineSpec, entry_pc: int) -> tuple[Vector, ...]:
    """48 and 48. The same spec and entry always give the same ones."""
    found = []
    inputs = list(_inputs(spec))
    for group, seed in (("dev", DEV_SEED), ("hidden", HIDDEN_SEED)):
        for index in range(SET_SIZE):
            values = [
                _argument(kind, one, index, seed, entry_pc, place)
                for place, (kind, one) in enumerate(inputs)
            ]
            noise = _random(seed, entry_pc, index, "noise").randbytes(_NOISE)
            found.append(Vector(group, index, (*values, noise)))
    return tuple(found)


def _above(bits: int) -> int:
    return 0xFFFFFFFF ^ (1 << bits) - 1


class _Setup:
    """Collects what the arguments of one vector put where."""

    def __init__(self, spec: M68kRoutineSpec) -> None:
        self.registers, self.noise = [0] * 16, [0xFFFFFFFF] * 16
        self.ram: list[tuple[int, bytes]] = []
        self.frames: tuple[Frame, ...] = ()
        self.looks: tuple[int, ...] = ()
        self.scripts: dict[int, Script] = {address: ((), value) for address, value in STEADY.items()}
        self.results = {stub.target: ([], []) for stub in spec.callee_stubs}

    def add(self, kind: str, one: Any, value: Any) -> None:
        if kind == "register" or kind == "pointer" and one.reg:
            number = NUMBER[one.reg]
            self.registers[number], self.noise[number] = value, _above(one.bits)
        elif kind == "field":
            self.ram.append((one.addr & 0xFFFF, value))
        elif kind == "pointer":
            self.ram.append((one.addr & 0xFFFF, value.to_bytes(one.bits // 8, "big")))
        elif kind == "script":
            self.scripts[one.addr] = (one.busy,) * (value >> 16), value & 0xFFFF
        elif kind == "frames":
            self.frames, self.looks = _frames_of(one, value)
        elif kind == "result":
            target, reg = one
            self.results[target][0].append((NUMBER[reg.reg], (1 << reg.bits) - 1, value))
        else:
            target, field = one
            self.results[target][1].append((field.addr & 0xFFFFFFFF, value))


def _advance(one: RegInputSpec | RamFieldSpec, bits: int, first: int, ordinal: int,
             chance: random.Random) -> int:
    """Walk the permitted values without repetition until the field's domain is exhausted."""
    mask = (1 << bits) - 1
    if one.values:
        values = tuple(dict.fromkeys(value & mask for value in one.values))
        index, size = values.index(first), len(values)
    else:
        low, high = _limits(one, bits)
        size = (high - low) // one.align + 1
        index = ((first - low) & mask) // one.align
    step = chance.randrange(1, size + 1)
    while gcd(step, size) != 1:
        step = step % size + 1
    index = (index + ordinal * step) % size
    return values[index] if one.values else (low + index * one.align) & mask


def _effect(stub: CalleeStubSpec, first: Effect, seed: bytes, ordinal: int) -> Effect:
    # The vector already supplied the first outputs. Every field gets its own stride.
    chance = _random(seed, stub.target)
    ccr = (chance.randrange(32) + ordinal * (2 * chance.randrange(16) + 1)) & 31
    if not ordinal:
        return Effect(first.registers, first.memory, first.clocks, first.waits, ccr)
    registers = tuple(
        (number, mask, _advance(reg, reg.bits, value, ordinal, chance))
        for reg, (number, mask, value) in zip(stub.regs, first.registers)
    )
    memory = []
    for field, (address, data) in zip(stub.ram, first.memory):
        changed = bytearray()
        for at in range(0, len(data), field.size):
            initial = int.from_bytes(data[at : at + field.size], "big")
            value = _advance(field, 8 * field.size, initial, ordinal, chance)
            changed += value.to_bytes(field.size, "big")
        memory.append((address, bytes(changed)))
    return Effect(registers, tuple(memory), first.clocks, first.waits, ccr)


def start_of(spec: M68kRoutineSpec, vector: Vector, fill: Literal["zero", "junk"]) -> Start:
    """With `zero`, registers that are not declared are 0, and the unused part of the others is so in
    less than half of the vectors. With `junk` each such byte is another one, and never the same."""
    setup, noise = _Setup(spec), vector.arguments[-1]
    for (kind, one), value in zip(_inputs(spec), vector.arguments):
        setup.add(kind, one, value)
    registers = []
    for number, (value, free) in enumerate(zip(setup.registers, setup.noise)):
        some = int.from_bytes(noise[4 * number : 4 * number + 4], "big")
        if free != 0xFFFFFFFF and (vector.index % 2 == 0 or some & 1):
            value |= (some ^ 0x5AA5C33C | 0x01000100) & free
        if fill == "junk":
            value ^= (some | 0x01010101) & free
        registers.append(value)
    registers[15] = spec.stack & 0xFFFFFFFF
    setup.noise[15] = 0
    codes = noise[64] & 0x1F
    if fill == "junk":
        codes ^= 0x1F & ~spec.live_in_ccr_mask
    frame = SENTINEL.to_bytes(4, "big")
    if spec.entry_mode == "rte":
        frame = (0x2000 | noise[65] % 6 << 8 | noise[66] & 0x1F).to_bytes(2, "big") + frame
    waiting = spec.vint.callees if spec.vint else ()
    effects = {}
    for stub in spec.callee_stubs:
        first = Effect(*map(tuple, setup.results[stub.target]), stub.cycles, stub.target in waiting)
        effects[stub.target] = EffectStream(partial(_effect, stub, first, noise))
    return Start(
        tuple(registers), tuple(setup.noise), spec.initial_sr | codes,
        (*setup.ram, (spec.stack & 0xFFFF, frame)), setup.scripts, effects, fill, setup.frames, setup.looks,
    )  # fmt: skip
