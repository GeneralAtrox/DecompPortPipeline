"""Faults around the frame interrupt, and in answers that do not fit into one program's, with right C of both kinds.

`HoldScene` waits in a loop of its own until a button is down, as many V-Ints as that takes. `PauseScene` waits twice,
through a callee. `WaitForFrame` is such a callee. All three were written for this file. The first two have a
`ram_visible` that leaves most out: it is for observers and callees, and a V-Int has to be shown everything.
"""
from __future__ import annotations

from matching.m68k_plant_code import CAMERA, Routine, Variant
from matching.m68k_plant_controls import SPRITES, VBLANK

_FLAG, _WAIT_AT = "0xFFFFF62A", 0x700
_FRAMES = {"counters": [{"addr": "0xFFFFFE0C", "size": 4}], "max_frames": 4}

HOLD = Routine(
    "HoldScene",
    """
    31FC 0001 F63A | move.w #$1, $f63a.w
    11FC 0010 F62A | move.b #$10, $f62a.w
    46FC 2300      | move.w #$2300, sr
    4A38 F62A      | tst.b $f62a.w
    66FA           | bne.b $410
    5278 EE90      | addq.w #$1, $ee90.w
    1038 F605      | move.b $f605.w, d0
    0200 0080      | andi.b #$80, d0
    67E2           | beq.b $406
    4278 F63A      | clr.w $f63a.w
    4E75           | rts
    """,
    {
        "initial_sr": 0x2700, "live_out_ccr_mask": 0x0F,
        "ram_inputs": [{"addr": "0xFFFFEE90", "size": 2}, {"addr": "0xFFFFFE0C", "size": 4}, {"addr": "0xFFFFF605"}],
        "ram_visible": [{"addr": "0xFFFFF62A", "size": 1}],
        "vint": _FRAMES | {
            "waits": [0x410], "ram": [{"addr": "0xFFFFF605", "values": [0, 0x10, 0x7F]}],
            "last": [{"addr": "0xFFFFF605", "values": [0x80, 0x90, 0xFF]}],
        },
        "cycles_min": 144, "cycles_max": 536,
    },
    """#include "gen_native.h"

void HoldScene(void)
{
    u32 held;
    gen_store(0xFFFFF63Au, 2, 1u);
    gen_native_charge(46u);
    do {
        gen_store(0xFFFFF62Au, 1, 0x10u);
        m68k.sr = 0x2300u;
        while (gen_load(0xFFFFF62Au, 1) != 0u) ;
        gen_store(0xFFFFEE90u, 2, gen_load(0xFFFFEE90u, 2) + 1u);
        held = gen_load(0xFFFFF605u, 1) & 0x80u;
        gen_native_charge(98u);
    } while (held == 0u);
    m68k.d[0] = (m68k.d[0] & 0xFFFFFF00u) | held;
    gen_store(0xFFFFF63Au, 2, 0u);
    m68k.sr = (u16)((m68k.sr & 0xFFF0u) | 4u);
}
""",
)  # fmt: skip

PAUSE = Routine(
    "PauseScene",
    """
    11FC 0008 F62A | move.b #$8, $f62a.w
    4EB8 0700      | jsr $700.w
    31F8 F604 EE94 | move.w $f604.w, $ee94.w
    11FC 0010 F62A | move.b #$10, $f62a.w
    4EB8 0700      | jsr $700.w
    31F8 F604 EE96 | move.w $f604.w, $ee96.w
    4E75           | rts
    """,
    {
        "ram_visible": [{"addr": "0xFFFFF604", "size": 2}],
        "live_out_ccr_mask": 0, "cycles_fixed": 228, "callee_stubs": [{"target": _WAIT_AT, "cycles": 52}],
        "vint": _FRAMES | {"callees": [_WAIT_AT], "ram": [{"addr": "0xFFFFF604", "size": 2}]},
        "ram_inputs": [{"addr": "0xFFFFF604", "size": 2}, {"addr": "0xFFFFFE0C", "size": 4}],
    },
    """#include "gen_native.h"

static void next_frame(u32 handler)
{
    gen_store(0xFFFFF62Au, 1, handler);
    gen_call(0x700u);
}

void PauseScene(void)
{
    next_frame(8u);
    gen_store(0xFFFFEE94u, 2, gen_load(0xFFFFF604u, 2));
    next_frame(0x10u);
    gen_store(0xFFFFEE96u, 2, gen_load(0xFFFFF604u, 2));
}
""",
)  # fmt: skip

WAIT = Routine(
    "WaitForFrame",
    """
    46FC 2300 | move.w #$2300, sr
    4A38 F62A | tst.b $f62a.w
    66FA      | bne.b $404
    4E75      | rts
    """,
    {
        "initial_sr": 0x2600, "cycles_fixed": 52, "vint": _FRAMES | {"waits": [0x404]},
        "ram_inputs": [{"addr": _FLAG, "values": [0, 8, 0x10, 0x28, 0x80]}, {"addr": "0xFFFFFE0C", "size": 4}],
    },
    """#include "gen_native.h"

void WaitForFrame(void)
{
    m68k.sr = 0x2300u;
    while (gen_load(0xFFFFF62Au, 1) != 0u) ;
    m68k.sr = 0x2304u;
}
""",
)  # fmt: skip

_SET, _OPEN = "        gen_store(0xFFFFF62Au, 1, 0x10u);\n", "        m68k.sr = 0x2300u;\n"
_SPIN = "        while (gen_load(0xFFFFF62Au, 1) != 0u) ;\n"
_COUNT = "        gen_store(0xFFFFEE90u, 2, gen_load(0xFFFFEE90u, 2) + 1u);\n"
_READ = "        held = gen_load(0xFFFFF605u, 1) & 0x80u;\n"
_CHARGE, _FIRST = "        gen_native_charge(98u);\n", "    gen_store(0xFFFFF63Au, 2, 1u);\n"
_FRAME, _ALL_FRAMES = _SET + _OPEN + _SPIN, _SET + _OPEN + _SPIN + _COUNT
_ONE, _TWO = "    next_frame(8u);\n", "    next_frame(0x10u);\n"
_COPY_1 = "    gen_store(0xFFFFEE94u, 2, gen_load(0xFFFFF604u, 2));\n"
_COPY_2 = "    gen_store(0xFFFFEE96u, 2, gen_load(0xFFFFF604u, 2));\n"
_TURN = ("    u32 held;\n", "    u32 held, turn = 0u;\n")
_NO_END = "it failed: no end: more accesses"  # said of the candidate, and never of an original without a V-Int
_FILL = "    { u32 i; for (i = 0u; i < 0x8000u; ++i) ram[i] ^= 0x55u; }\n"
_STORE = "    set_word(&m68k.d[0], sum);\n"


def _hold(name: str, wanted: str, *changes: tuple[str, str]) -> Variant:
    return Variant(name, HOLD, changes, wanted)


def _pause(name: str, wanted: str, *changes: tuple[str, str]) -> Variant:
    return Variant(name, PAUSE, changes, wanted)


FRAME_FAULTS: dict[str, tuple[Variant, ...]] = {
    "G32_fault_in_a_later_answer": (
        Variant("in the runs of the second entry", VBLANK, (("if (m68k.pc == 0x400u) {", "{"),),
                "entry 0x408: ", "no verdict|entry 0x400: ", limits={"trace_words": 0x2800}),
        Variant("an event that is left out", SPRITES,
                (("            gen_observe(0x418u);\n", "            if (m68k.d[7] & 0xFFFFu) gen_observe(0x418u);\n"),),
                "vectors differ", "no verdict", limits={"trace_words": 0x8000}),
        Variant("a trace that no answer has room for", CAMERA, ((_STORE, _STORE + _FILL),),
                "the trace of one vector alone takes more than 16384 words", "no verdict", limits={"trace_words": 0x4000}),
    ),
    "G33_wrong_wait_for_the_frame": (
        _hold("for another handler", "is vint:0x000012.*, not vint:0x000010", ("1, 0x10u)", "1, 0x12u)")),
        _hold("the flag cleared by hand", _NO_END, (_SPIN, "        gen_store(0xFFFFF62Au, 1, 0u);\n")),
        _hold("no wait after the first", _NO_END, _TURN, (_FRAME, "        if (turn++ == 0u) {\n" + _FRAME + "        }\n")),
        _hold("each wait twice", r"at call 1, of vint:|\d+ calls, not", (_FRAME, _FRAME + _FRAME)),
        _hold("one wait more at the end", r"\d+ calls, not", ("    } while (held == 0u);\n", "    } while (held == 0u);\n" + _FRAME)),
        _hold("no loop", r"\d+ calls, not", (_ALL_FRAMES + _READ + _CHARGE + "    } while (held == 0u);\n",
              _ALL_FRAMES + _READ + _CHARGE + "    } while (0);\n")),
        _hold("with the V-Int masked", _NO_END, ("m68k.sr = 0x2300u", "m68k.sr = 0x2700u")),
        _hold("with another mask", r"is vint:0x000010\(0x20\), not vint:0x000010\(0x23\)", ("m68k.sr = 0x2300u", "m68k.sr = 0x2000u")),
    ),
    "G34_work_on_the_wrong_side_of_a_wait": (
        _hold("a store before it", "at call 0, of vint:0x000010, ram", (_ALL_FRAMES, _COUNT + _FRAME)),
        _hold("a store behind it", "at call 0, of vint:0x000010, ram",
              (_FIRST, ""), (_FRAME, _FRAME + "    " + _FIRST)),
        _hold("a load before it", r"\d+ calls, not", (_FRAME + _COUNT + _READ, _READ + _FRAME + _COUNT)),
        _hold("the store behind it left out", "ram", (_COUNT, "")),
        _hold("the store behind it only once", "at call 2, of vint:0x000010, ram", _TURN,
              (_COUNT, "        if (turn++ == 0u)\n    " + _COUNT)),
    ),
    "G35_wrong_wait_in_a_callee": (
        _pause("the handlers exchanged", "is vint:0x000010.*, not vint:0x000008", (_ONE, _TWO), (_COPY_1 + _TWO, _COPY_1 + _ONE)),
        _pause("the second handler is the first", "is vint:0x000008.*, not vint:0x000010", (_TWO, _ONE)),
        _pause("the second flag not set", r"\d+ calls, not", (_TWO, "    gen_call(0x700u);\n")),
        _pause("the first copy behind the second wait", r"at call 3, of vint:0x000010, ram\+0xee9[45]", (_COPY_1 + _TWO, _TWO + _COPY_1)),
        _pause("both copies of the same frame", r"ram\+0xee9[67]", (_COPY_2, _COPY_2.replace("0xFFFFF604u", "0xFFFFEE94u"))),
        Variant("a wait that lets nothing in", WAIT, (("0x2300u", "0x2600u"),), _NO_END),
        Variant("a wait that does not wait", WAIT, ((_SPIN[4:], ""),), "0 calls, not 1"),
    ),
}  # fmt: skip

FRAME_CLEAN: dict[str, tuple[Variant, ...]] = {
    "PC17_answers_in_pieces": (
        Variant("a few vectors in each", CAMERA, (), "", limits={"trace_words": 0x4000}),
        Variant("two entries", VBLANK, (), "", limits={"trace_words": 0x4000}),
        Variant("many events", SPRITES, (), "", limits={"trace_words": 0x10000}),
    ),
    "PC18_waits_for_the_frame": (
        _hold("until a button is down", ""),
        _hold("in a loop of another form", "",
              ("    do {\n", "    for (;;) {\n"), ("    } while (held == 0u);\n", "        if (held != 0u) break;\n    }\n")),
        _hold("with a wider load", "", ("while (gen_load(0xFFFFF62Au, 1) != 0u) ;", "while (gen_load(0xFFFFF62Au, 2) >> 8 != 0u) ;")),
        _pause("in a callee", ""),
        Variant("the callee itself", WAIT, (), ""),
        Variant("the same in pieces", HOLD, (), "", limits={"trace_words": 0x4000}),
    ),
}  # fmt: skip
