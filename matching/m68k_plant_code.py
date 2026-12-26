"""Small routines for the self-test of the MC68000 judge: machine code, spec and a C version of each.

All of it was written for this file. They have the habits of hand-written console code: registers
that carry two things, loops with two ends, several entries, and saves that go back elsewhere.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace
from typing import Any

from matching.m68k_spec import M68kRoutineSpec, parse_spec

BASE = 0x400
IMAGE_SIZE = 0x800


@dataclass(frozen=True)
class Routine:
    """`listing` has the words of one instruction a line, and behind them how it reads."""

    name: str
    listing: str
    facts: dict[str, Any]
    source: str
    data: tuple[tuple[int, bytes], ...] = ()

    @property
    def rows(self) -> list[tuple[bytes, str]]:
        pairs = (line.split("|") for line in self.listing.strip().splitlines())
        return [(bytes.fromhex(words), text.strip()) for words, text in pairs]

    @property
    def spec(self) -> M68kRoutineSpec:
        size = sum(len(code) for code, _ in self.rows)
        return parse_spec({"symbol": self.name, "entries": [BASE], "span_va": BASE, "span_bytes": size} | self.facts)

    @property
    def rom(self) -> bytes:
        return cartridge([(BASE, b"".join(code for code, _ in self.rows)), *self.data])


@dataclass(frozen=True)
class Variant:
    """`changes` turn the right C into the wrong one. `wanted` has to be found in what the judge says,
    and `unwanted` must not. `facts` change the spec, and `limits` go to the judge. The lint does not see one that
    `is_compiled_only`."""

    name: str
    routine: Routine
    changes: tuple[tuple[str, str], ...]
    wanted: str
    unwanted: str = ""
    facts: dict[str, Any] = field(default_factory=dict)
    is_compiled_only: bool = False
    limits: dict[str, int] = field(default_factory=dict)

    @property
    def spec(self) -> M68kRoutineSpec:
        return replace(self.routine.spec, **self.facts)

    @property
    def source(self) -> str:
        source = self.routine.source
        for old, new in self.changes:
            if source.count(old) != 1:
                raise ValueError(f"{self.name}: {old!r} is there {source.count(old)} times")
            source = source.replace(old, new)
        return source


def cartridge(pieces: list[tuple[int, bytes]], size: int = IMAGE_SIZE) -> bytes:
    """An image that loads as a cartridge: 64 vectors, a header, and the pieces."""
    image = bytearray(size)
    struct.pack_into(">64I", image, 0, 0x00FFFE00, *[BASE] * 63)
    image[0x100:0x200] = b" " * 0x100
    for at, text in ((0x100, b"SEGA MEGA DRIVE "), (0x110, b"(C)PLANT 2026.JAN"), (0x120, b"SELF TEST"),
                     (0x150, b"SELF TEST"), (0x180, b"GM 00000000-00"), (0x1F0, b"JUE")):  # fmt: skip
        image[at : at + len(text)] = text
    struct.pack_into(">HIIII", image, 0x18E, 0, 0, size - 1, 0xFF0000, 0xFFFFFF)
    for at, data in pieces:
        image[at : at + len(data)] = data
    struct.pack_into(">H", image, 0x18E, sum(struct.unpack(f">{(size - 0x200) // 2}H", image[0x200:])) & 0xFFFF)
    return bytes(image)


SET_WORD = """#include "gen_native.h"

static void set_word(u32 *reg, u32 value)
{
    *reg = (*reg & 0xFFFF0000u) | (value & 0xFFFFu);
}
"""

_CODES = """
static void move_codes(u32 value, u32 sign)
{
    u32 codes = value & sign ? 8u : 0u;
    if (!value) codes |= 4u;
    m68k.sr = (u16)((m68k.sr & 0xFF10u) | codes);
}
"""

LONG_SUB = Routine(
    "LongSubtract",
    """
    9041 | sub.w d1, d0
    9543 | subx.w d3, d2
    2080 | move.l d0, (a0)
    4E75 | rts
    """,
    {
        "live_in_regs": [{"reg": "d0"}, *({"reg": name, "bits": 16} for name in ("d1", "d2", "d3"))],
        "pointer_bindings": [{"reg": "a0", "base": "0xFFFF9000", "stride": 4, "count": 8}], "cycles_fixed": 36,
    },
    SET_WORD + _CODES + """
void LongSubtract(void)
{
    u32 low = (m68k.d[0] & 0xFFFFu) - (m68k.d[1] & 0xFFFFu);
    u32 high = (m68k.d[2] & 0xFFFFu) - (m68k.d[3] & 0xFFFFu) - (low >> 31);
    set_word(&m68k.d[0], low);
    set_word(&m68k.d[2], high);
    m68k.sr = (u16)((m68k.sr & 0xFF00u) | (high >> 31 << 4));
    gen_store(m68k.a[0], 4, m68k.d[0]);
    move_codes(m68k.d[0], 0x80000000u);
}
""",
)  # fmt: skip

POINTER = Routine(
    "FollowPointer",
    """
    305C | movea.w (a4)+, a0
    3010 | move.w (a0), d0
    4E75 | rts
    """,
    {
        "pointer_bindings": [
            {"reg": "a4", "base": "0xFFFF9000"}, {"addr": "0xFFFF9000", "bits": 16, "base": "0xFFFFB000", "count": 16},
        ],
        "ram_inputs": [{"addr": "0xFFFFB000", "size": 2, "count": 16}], "cycles_fixed": 32,
    },
    SET_WORD + _CODES + """
void FollowPointer(void)
{
    u32 value;
    m68k.a[0] = (u32)(s32)(s16)gen_load(m68k.a[4], 2);
    m68k.a[4] += 2u;
    value = gen_load(m68k.a[0], 2);
    set_word(&m68k.d[0], value);
    move_codes(value, 0x8000u);
}
""",
)  # fmt: skip

BYTE_STACK = Routine(
    "ByteOnStack",
    """
    1F00 | move.b d0, -(a7)
    121F | move.b (a7)+, d1
    3410 | move.w (a0), d2
    4E75 | rts
    """,
    {
        "live_in_regs": [{"reg": "d0", "bits": 8}],
        "pointer_bindings": [{"reg": "a0", "base": "0xFFFF9000", "count": 8}],
        "ram_inputs": [{"addr": "0xFFFF9000", "size": 2, "count": 9}], "cycles_fixed": 40,
    },
    SET_WORD + _CODES + """
void ByteOnStack(void)
{
    m68k.a[7] -= 2u;
    gen_store(m68k.a[7], 1, m68k.d[0]);
    m68k.d[1] = (m68k.d[1] & 0xFFFFFF00u) | gen_load(m68k.a[7], 1);
    m68k.a[7] += 2u;
    set_word(&m68k.d[2], gen_load(m68k.a[0], 2));
    move_codes(m68k.d[2] & 0xFFFFu, 0x8000u);
}
""",
)  # fmt: skip

CAMERA = Routine(
    "CameraSum",
    """
    D078 EE80 | add.w $ee80.w, d0
    D078 EE82 | add.w $ee82.w, d0
    31C0 EE90 | move.w d0, $ee90.w
    4E75      | rts
    """,
    {
        "live_in_regs": [{"reg": "d0", "bits": 16}],
        "ram_inputs": [{"addr": "0xFFFFEE80", "size": 2}, {"addr": "0xFFFFEE82", "size": 2}],
        "live_out_ccr_mask": 0x0F, "cycles_fixed": 52,
    },
    SET_WORD + _CODES + """
void CameraSum(void)
{
    u32 sum = m68k.d[0] + gen_load(0xFFFFEE80u, 2);
    sum = (sum + gen_load(0xFFFFEE82u, 2)) & 0xFFFFu;
    set_word(&m68k.d[0], sum);
    gen_store(0xFFFFEE90u, 2, sum);
    move_codes(sum, 0x8000u);
}
""",
)  # fmt: skip

STREAM = Routine(
    "ReadStream",
    """
    1438 EE80      | move.b $ee80.w, d2
    4EB9 0000 0700 | jsr $700.l
    2040           | movea.l d0, a0
    4EB9 0000 0700 | jsr $700.l
    4E75           | rts
    """,
    {
        "ram_inputs": [{"addr": "0xFFFFEE80", "low": -128, "high": 127}],
        "callee_stubs": [{"target": 0x700, "regs": [{"reg": "d0"}], "reads": ["d2"],
                          "ram": [{"addr": "0xFFFFEE90", "size": 2, "low": -6, "high": 6, "align": 2}]}],
        "cycles_fixed": 104,
    },
    """#include "gen_native.h"

void ReadStream(void)
{
    m68k.d[2] = (m68k.d[2] & 0xFFFFFF00u) | gen_load(0xFFFFEE80u, 1);
    gen_call(0x700u);
    m68k.a[0] = m68k.d[0];
    gen_call(0x700u);
}
""",
)


LEAVES = (LONG_SUB, POINTER, BYTE_STACK, CAMERA)
