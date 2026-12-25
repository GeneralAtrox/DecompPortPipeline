"""The four routines that the MC68000 judge has to accept, and that most of its planted faults are
made of: a wave table, a sprite loop with two ends, a frame interrupt with two entries, and a routine
that calls through a table with saved registers. They were written for this file."""
from __future__ import annotations

from matching.m68k_plant_code import SET_WORD, Routine

_MAP_AT = 0x500  # where the sprites' pieces are: a height and a width each

WAVE = Routine(
    "WaveDeform",
    """
    0C38 0006 B005 | cmpi.b #$6, $b005.w
    642A           | bcc.b $432
    3038 EE84      | move.w $ee84.w, d0
    4840           | swap d0
    3438 F604      | move.w $f604.w, d2
    E44A           | lsr.w #$2, d2
    7607           | moveq #$7, d3
    4BFA 001C      | lea.l $434(pc), a5
    43F8 EEEA      | lea.l $eeea.w, a1
    0242 0007      | andi.w #$7, d2
    1035 2000      | move.b (a5, d2.w), d0
    4880           | ext.w d0
    D041           | add.w d1, d0
    22C0           | move.l d0, (a1)+
    5242           | addq.w #$1, d2
    51CB FFEE      | dbra d3, $41e
    4E75           | rts
    """,
    {
        "observer_pcs": [0x41A], "observer_regs": ["d1", "d2", "a5"], "live_out_ccr_mask": 0,
        "live_in_regs": [{"reg": "d1", "bits": 16}],
        "ram_inputs": [
            {"addr": "0xFFFFB005", "values": [0, 1, 4, 5, 6, 7, 0x7F, 0x80, 0x86, 0xFF]},
            {"addr": "0xFFFFEE84", "size": 2}, {"addr": "0xFFFFF604", "size": 2},
        ],
        "cycles_min": 42, "cycles_max": 550,
    },
    SET_WORD + """
static u32 wave_height(u32 index)
{
    return (u32)(s32)(s8)gen_load(0x434u + index, 1);
}

void WaveDeform(void)
{
    u32 step, lines, value;
    u32 out = 0xFFFFEEEAu;
    if ((u8)gen_load(0xFFFFB005u, 1) >= 6u) {
        gen_native_charge(42u);
        return;
    }
    step = gen_load(0xFFFFF604u, 2) >> 2;
    set_word(&m68k.d[2], step);
    m68k.a[5] = 0x434u;
    gen_observe(0x41Au);
    value = gen_load(0xFFFFEE84u, 2) << 16;
    for (lines = 0; lines < 8u; ++lines) {
        step &= 7u;
        set_word(&value, wave_height(step) + m68k.d[1]);
        gen_store(out, 4, value);
        out += 4u;
        ++step;
    }
    m68k.d[0] = value;
    set_word(&m68k.d[2], step);
    m68k.d[3] = 0xFFFFu;
    m68k.a[1] = out;
    gen_native_charge(550u);
}
""",
    ((0x434, bytes((0, 5, 11, 15, 0, 251, 245, 241))),),
)  # fmt: skip

SPRITES = Routine(
    "SpriteCull",
    """
    1419           | move.b (a1)+, d2
    4882           | ext.w d2
    D441           | add.w d1, d2
    3CC2           | move.w d2, (a6)+
    1419           | move.b (a1)+, d2
    4882           | ext.w d2
    D440           | add.w d0, d2
    0642 0020      | addi.w #$20, d2
    0C42 0060      | cmpi.w #$60, d2
    630E           | bls.b $426
    0242 01FF      | andi.w #$1ff, d2
    3CC2           | move.w d2, (a6)+
    5347           | subq.w #$1, d7
    5BCC FFDE      | dbmi d4, $400
    4E75           | rts
    554E           | subq.w #$2, a6
    51CC FFD6      | dbra d4, $400
    4E75           | rts
    """,
    {
        "observer_pcs": [0x416, 0x418], "observer_regs": ["d2", "a1", "a6"], "live_out_ccr_mask": 0,
        "live_in_regs": [
            {"reg": "d0", "bits": 16}, {"reg": "d1", "bits": 16}, {"reg": "d4", "bits": 16, "low": 0, "high": 7},
            {"reg": "d7", "bits": 16, "low": 0, "high": 9},
        ],
        "pointer_bindings": [
            {"reg": "a1", "base": _MAP_AT, "count": 16}, {"reg": "a6", "base": "0xFFFFF800", "stride": 8, "count": 16},
        ],
        "preserved_regs": ["d0", "d1", "d3", "d5", "d6"],
        "ram_visible": [{"addr": "0xFFFFF800", "size": 0x100}],
        "cycles_min": 104, "cycles_max": 772,
    },
    SET_WORD + """
static u32 next_offset(void)
{
    u32 offset = (u32)(s32)(s8)gen_load(m68k.a[1], 1);
    m68k.a[1] += 1u;
    return offset;
}

static void put_cell(u32 value)
{
    gen_store(m68k.a[6], 2, value);
    m68k.a[6] += 2u;
}

void SpriteCull(void)
{
    u32 left;
    do {
        put_cell(next_offset() + m68k.d[1]);
        set_word(&m68k.d[2], next_offset() + m68k.d[0] + 0x20u);
        gen_observe(0x416u);
        if ((u16)m68k.d[2] <= 0x60u) {
            m68k.a[6] -= 2u;
            gen_native_charge(84u);
        } else {
            gen_observe(0x418u);
            set_word(&m68k.d[2], m68k.d[2] & 0x1FFu);
            put_cell(m68k.d[2]);
            set_word(&m68k.d[7], m68k.d[7] - 1u);
            if ((s16)m68k.d[7] < 0) {
                gen_native_charge(112u);
                return;
            }
            gen_native_charge(94u);
        }
        left = m68k.d[4] & 0xFFFFu;
        set_word(&m68k.d[4], left - 1u);
    } while (left != 0u);
    gen_native_charge(20u);
}
""",
    ((_MAP_AT, bytes((7 * number * number + 90 * (number & 1)) & 0xFF for number in range(64))),),
)  # fmt: skip

VBLANK = Routine(
    "VBlankHandler",
    """
    0C38 0034 F600      | cmpi.b #$34, $f600.w
    673A                | beq.b $442
    33FC 0100 00A1 1100 | move.w #$100, $a11100.l
    0839 0000 00A1 1100 | btst.b #$0, $a11100.l
    66F6                | bne.b $410
    23F8 F610 00C0 0004 | move.l $f610.w, $c00004.l
    33FC 8174 00C0 0004 | move.w #$8174, $c00004.l
    33FC 0000 00A1 1100 | move.w #$0, $a11100.l
    4EB9 0000 1340      | jsr $1340.l
    46FC 2300           | move.w #$2300, sr
    4A78 F602           | tst.w $f602.w
    6602                | bne.b $444
    4E73                | rte
    4EF9 0000 1E7A      | jmp $1e7a.l
    """,
    {
        "entries": [0x400, 0x408], "observer_pcs": [0x432], "exit_pcs": [0x1E7A], "entry_mode": "rte",
        "initial_sr": 0x2600, "device": True,
        "ram_inputs": [
            {"addr": "0xFFFFF600", "values": [0x34, 0, 0x33, 0x35, 0xB4]},
            {"addr": "0xFFFFF602", "size": 2, "values": [0, 0, 1, 0x7FFF, 0x8000, 0xFFFF]},
            {"addr": "0xFFFFF610", "size": 4},
        ],
        "mmio_scripts": [{"addr": 0xA11100, "busy": 0x100, "ready": [0], "max_polls": 4}],
        "callee_stubs": [{"target": 0x1340, "regs": [{"reg": "d0"}], "ram": [{"addr": "0xFFFFF620"}], "cycles": 100}],
        "cycles_min": 46, "cycles_max": 440,
    },
    """#include "gen_native.h"

static void leave_interrupt(void)
{
    m68k.sr = (u16)gen_load(m68k.a[7], 2);
    m68k.pc = gen_load(m68k.a[7] + 2u, 4);
    m68k.a[7] += 6u;
}

void VBlankHandler(void)
{
    u32 pending;
    if (m68k.pc == 0x400u) {
        if (gen_load(0xFFFFF600u, 1) == 0x34u) {
            gen_native_charge(46u);
            leave_interrupt();
            return;
        }
        gen_native_charge(24u);
    }
    gen_device_wr(0xA11100u, 2, 0x100u);
    while (gen_device_rd(0xA11100u, 1) & 1u)
        gen_native_charge(30u);
    gen_device_wr(0xC00004u, 4, gen_load(0xFFFFF610u, 4));
    gen_device_wr(0xC00004u, 2, 0x8174u);
    gen_device_wr(0xA11100u, 2, 0u);
    gen_observe(0x432u);
    gen_call(0x1340u);
    m68k.sr = 0x2300u;
    pending = gen_load(0xFFFFF602u, 2);
    if (pending != 0u) {
        gen_native_charge(190u);
        if (pending & 0x8000u)
            m68k.sr |= 8u;
        m68k.pc = 0x1E7Au;
        return;
    }
    gen_native_charge(196u);
    leave_interrupt();
}
""",
)  # fmt: skip

STRIP = Routine(
    "StripSave",
    """
    48E7 040C | movem.l d5/a4-a5, -(a7)
    48A7 4E00 | movem.w d1/d4-d6, -(a7)
    227B 0010 | movea.l $41a(pc, d0.w), a1
    4E91      | jsr (a1)
    4C9F 0072 | movem.w (a7)+, d1/d4-d6
    4CDF 5020 | movem.l (a7)+, d5/a4/a6
    D241      | add.w d1, d1
    4E75      | rts
    """,
    {
        "live_in_regs": [
            {"reg": "d0", "bits": 16, "values": [0, 4]}, {"reg": "a5"},
            *({"reg": name, "bits": 16} for name in ("d1", "d4", "d6")),
        ],
        "preserved_regs": ["d3", "d5", "a4", "a5"],
        "callee_stubs": [
            {"target": 0x700, "regs": [{"reg": "d1"}, {"reg": "d6", "bits": 16}], "reads": ["d1", "a4"], "cycles": 40},
            {"target": 0x720, "regs": [{"reg": "a0"}], "reads": ["d4", "a5"], "cycles": 60},
        ],
        "cycles_min": 214, "cycles_max": 234,
    },
    """#include "gen_native.h"

static u32 widened(u32 value)
{
    return (u32)(s32)(s16)value;
}

static u32 sum_codes(u32 source, u32 sum)
{
    u32 codes = source & 0x8000u ? 0x11u : 0u;
    if (sum & 0x8000u) codes |= 8u;
    if (!(sum & 0xFFFFu)) codes |= 4u;
    if ((source ^ sum) & 0x8000u) codes |= 2u;
    return codes;
}

void StripSave(void)
{
    u32 height = widened(m68k.d[1]);
    u32 first = widened(m68k.d[4]), last = widened(m68k.d[6]);
    m68k.a[1] = gen_load(0x41Au + widened(m68k.d[0]), 4);
    gen_call(m68k.a[1]);
    m68k.d[4] = first;
    m68k.d[6] = last;
    m68k.a[6] = m68k.a[5];
    m68k.d[1] = (height & 0xFFFF0000u) | ((height + height) & 0xFFFFu);
    m68k.sr = (u16)((m68k.sr & 0xFF00u) | sum_codes(height, height + height));
    gen_native_charge(174u);
}
""",
    ((0x41A, bytes.fromhex("0000070000000720")),),
)  # fmt: skip

CONTROLS = {
    "PC1_leaf_wave_deformer": WAVE,
    "PC2_custom_abi_sprite_cull": SPRITES,
    "PC3_multi_entry_mmio_rte": VBLANK,
    "PC4_asymmetric_movem_signext": STRIP,
}
