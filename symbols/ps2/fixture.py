"""A small made-up PlayStation 2 program with two overlays at one address, for planted faults.

Nothing in it is from a game. Each function is given by what it does, and `Layout` puts them one
after the other as Metrowerks' and Sony's linkers do.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Callable, Mapping

from formats.ps2 import MACH_5900, OVERLAY_HEADER, OVERLAY_MAGIC

BASE, SLOT = 0x100000, 0x140000
ZERO, AT, V0, V1, A0, A1, A2, T0, S0, SP, GP, RA = 0, 1, 2, 3, 4, 5, 6, 8, 16, 29, 28, 31
NOP, RETURN = 0, 0x03E00008
Places = Mapping[str, int]
Body = Callable[[Places, int], list[int]]


def imm(op: int, rt: int, rs: int, value: int) -> int:
    return op << 26 | rs << 21 | rt << 16 | value & 0xFFFF


def addiu(rt: int, rs: int, value: int) -> int:
    return imm(9, rt, rs, value)


def addu(rd: int, rs: int, rt: int) -> int:
    return rs << 21 | rt << 16 | rd << 11 | 0x21


def move(rd: int, rs: int) -> int:
    return rs << 21 | rd << 11 | 0x2D


def lw(rt: int, value: int, rs: int) -> int:
    return imm(35, rt, rs, value)


def call(va: int) -> int:
    return 3 << 26 | va >> 2 & 0x03FFFFFF


def jump(va: int) -> int:
    return call(va) & ~(1 << 26)


def beq(rs: int, rt: int, words: int) -> int:
    return imm(4, rt, rs, words)


def high(va: int) -> int:
    return va + 0x8000 >> 16 & 0xFFFF


def lui(rt: int, value: int) -> int:
    return imm(15, rt, 0, value)


def framed(save: int, *middle: int) -> list[int]:
    """A function that keeps $s0 with `sq` (31) or `sd` (63)."""
    load = {31: 30, 63: 55}[save]
    return [addiu(SP, SP, -32), imm(63, RA, SP, 16), imm(save, S0, SP, 0), *middle,
            imm(55, RA, SP, 16), imm(load, S0, SP, 0), RETURN, addiu(SP, SP, 32)]  # fmt: skip


def leaf(seed: int, length: int = 20) -> list[int]:
    return [addiu(V0, A0, seed), *(imm(12 + at % 3, V0, V0, seed * 7 + at) for at in range(length)), RETURN, NOP]


def switch(op: int, table: int, own: int, cases: int = 5) -> list[int]:
    """`switch (a - 3)`, with the lowest case taken away by `addi` (8) or `addiu` (9)."""
    return [
        imm(op, V0, A0, -3), imm(11, AT, V0, cases), beq(AT, ZERO, 7 + 2 * cases), V0 << 16 | V0 << 11 | 2 << 6,
        lui(V1, high(table)), addiu(V1, V1, table), addu(V0, V0, V1), lw(V0, 0, V0), V0 << 21 | 8, NOP,
        *(word for case in range(cases) for word in (RETURN, addiu(V0, ZERO, case + 40))), RETURN, move(V0, ZERO),
    ]  # fmt: skip


def cases_of(own: int, cases: int = 5) -> list[int]:
    return [own + 40 + 8 * case for case in range(cases)]


@dataclass(frozen=True)
class Piece:
    name: str
    body: Body
    align: int = 16


@dataclass
class Layout:
    """Where everything is, found by laying the pieces out twice."""

    pieces: list[Piece]
    base: int
    outside: dict[str, int] = field(default_factory=dict)
    places: dict[str, int] = field(default_factory=dict)
    sizes: dict[str, int] = field(default_factory=dict)
    words: list[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        for _ in range(2):
            self.words = []
            for piece in self.pieces:
                while (self.base + 4 * len(self.words)) % piece.align:
                    self.words.append(NOP)
                va = self.base + 4 * len(self.words)
                body = piece.body({**dict.fromkeys(_NAMES, BASE), **self.outside, **self.places}, va)
                self.places[piece.name], self.sizes[piece.name] = va, 4 * len(body)
                self.words += body
            while len(self.words) % 32:
                self.words.append(NOP)

    @property
    def data(self) -> bytes:
        return struct.pack(f"<{len(self.words)}I", *(word & 0xFFFFFFFF for word in self.words))


_NAMES = ("entry", "chooser", "long", "other", "pointed", "after", "small", "table", "value", "pointers", "gcc", "gcc2", "town")


def main_pieces(lowest: int = 9, save: int = 31) -> list[Piece]:
    return [
        Piece("entry", lambda at, va: framed(save, call(at["chooser"]), NOP, call(at["long"]), NOP, call(at["gcc"]), NOP,
                                             call(SLOT + OVERLAY_HEADER), NOP)),  # fmt: skip
        Piece("chooser", lambda at, va: switch(lowest, at["table"], va)),
        Piece("long", lambda at, va: [lui(A1, high(at["value"])), lw(A1, at["value"], A1), *leaf(3, 24)]),
        Piece("other", lambda at, va: framed(save, move(S0, A0), call(at["small"]), NOP, move(A0, S0),
                                             call(at["long"]), addiu(A1, S0, 77), *leaf(5, 16)[:-2])),  # fmt: skip
        Piece("small", lambda at, va: [RETURN, addiu(V0, A0, 9)]),
        Piece("pointed", lambda at, va: leaf(11)),
        Piece("after", lambda at, va: leaf(13)),
        Piece("gcc", lambda at, va: framed(63, call(at["gcc2"]), NOP), 16),
        Piece("gcc2", lambda at, va: leaf(17, 5), 8),
        Piece("table", lambda at, va: cases_of(at["chooser"])),
        Piece("value", lambda at, va: [0x12345, 0x6789]),
        Piece("pointers", lambda at, va: [at["pointed"], 0x7FFFFFFF]),
    ]  # fmt: skip


FUNCTIONS = ("entry", "chooser", "long", "other", "small", "pointed", "after", "gcc", "gcc2")


def overlay(number: int, seed: int, name: str, base: int = SLOT) -> bytes:
    """An overlay with one function that saves a register and one leaf."""
    start = base + OVERLAY_HEADER
    layout = Layout([Piece("first", lambda at, va: framed(31, *leaf(seed)[:-2])), Piece("second", lambda at, va: leaf(seed + 1))], start)
    header = struct.pack("<7I", number, base, len(layout.data), 0, 64, base, base)
    return OVERLAY_MAGIC + header + name.encode().ljust(32, b"\0") + layout.data


def container(*files: bytes) -> bytes:
    at, rows = 8 + 8 * len(files), []
    for data in files:
        rows.append(struct.pack("<2I", at, len(data)))
        at += len(data)
    return b"STM\0" + struct.pack("<I", len(files)) + b"".join(rows) + b"".join(files)


def elf(code: bytes, slots: list[tuple[int, int]], entry: int = BASE, flags: int = MACH_5900 | 0x20000001) -> bytes:
    """A program without sections: one loaded part and an empty program header for each overlay."""
    count, start = 1 + len(slots), 0x1000
    header = b"\x7fELF\x01\x01\x01" + bytes(9)
    header += struct.pack("<2H5I6H", 2, 8, 1, entry, 52, 0, flags, 52, 32, count, 0, 0, 0)
    rows = [struct.pack("<8I", 1, start, BASE, BASE, len(code), len(code) + 0x1000, 7, 16)]
    rows += [struct.pack("<8I", 1, start, va, va, 0, size, 7, 16) for va, size in slots]
    return (header + b"".join(rows)).ljust(start, b"\0") + code
