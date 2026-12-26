"""Faults in how a routine looks for the frame interrupt, with right C beside them: waits without their loop, reads
of the flag outside of a wait, a wait of the user's, and longs and words of which only a part is the flag.

A `Check` asks what no source can: that the interpreter and the harness take the same V-Ints from any input, and
that neither takes one, or goes down, where there is none to take.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, replace
from typing import Callable, Sequence

from core.stamp import short_temp_dir
from matching.m68k_harness import Harness
from matching.m68k_msvc import Toolset
from matching.m68k_plant_code import BASE, Routine, Variant
from matching.m68k_plant_frames import HOLD, PAUSE, WAIT
from matching.m68k_trace import Original, Reader, Run, explained
from matching.m68k_vectors import Start
from matching.m68k_verify import FILLS, M68kOriginal
from matching.m68k_vint import VINT

_INCLUDE = '#include "gen_native.h"\n\n'
_COUNTER = {"addr": "0xFFFFFE0C", "size": 4}
_SET_FLAG = {"addr": "0xFFFFF62A", "values": [0, 8, 0x10, 0x80]}
_FIRST_WORD, _FIRST_FLAG = "0xFFFF0000", {"addr": "0xFFFF0000", "values": [0, 1, 0x10, 0x80]}
_PRIVILEGE = "exception 8: privilege violation"


def _facts(clocks: int, wait: int, *fields: dict, flag: str = "0xFFFFF62A", **more: object) -> dict:
    vint = {"flag": flag, "waits": [wait], "counters": [_COUNTER], "max_frames": 2}
    return {"initial_sr": 0x2300, "cycles_fixed": clocks, "vint": vint, "ram_inputs": [_COUNTER, *fields]} | more


EARLY = Routine(
    "EarlyLook",
    """
    46FC 2300      | move.w #$2300, sr
    11F8 F62A EE90 | move.b $f62a.w, $ee90.w
    4A38 F62A      | tst.b $f62a.w
    66FA           | bne.b $40a
    4E75           | rts
    """,
    _facts(72, 0x40A, _SET_FLAG, initial_sr=0x2600),
    _INCLUDE + """void EarlyLook(void)
{
    m68k.sr = 0x2300u;
    gen_store(0xFFFFEE90u, 1, gen_load(0xFFFFF62Au, 1));
    while (gen_load(0xFFFFF62Au, 1) != 0u) ;
    m68k.sr = 0x2304u;
}
""",
)
TURNS = Routine(
    "CountTurns",
    """
    5278 EE90 | addq.w #$1, $ee90.w
    4A38 F62A | tst.b $f62a.w
    66F6      | bne.b $400
    4E75      | rts
    """,
    _facts(52, 0x404, _SET_FLAG, {"addr": "0xFFFFEE90", "size": 2}, live_out_ccr_mask=0x0F),
    _INCLUDE + """void CountTurns(void)
{
    do {
        gen_store(0xFFFFEE90u, 2, gen_load(0xFFFFEE90u, 2) + 1u);
    } while (gen_load(0xFFFFF62Au, 1) != 0u);
    m68k.sr = (u16)((m68k.sr & 0xFFF0u) | 4u);
}
""",
)
USER = Routine(
    "UserModeWait",
    """
    11FC 0010 F62A | move.b #$10, $f62a.w
    027C DFFF      | andi.w #$dfff, sr
    4EB8 0700      | jsr $700.w
    4E75           | rts
    """,
    {
        "cycles_fixed": 122, "live_out_ccr_mask": 0, "ram_inputs": [_COUNTER],
        "callee_stubs": [{"target": 0x700, "cycles": 52, "reads": ["d0"]}],
        "vint": {"callees": [0x700], "counters": [_COUNTER]},
    },
    _INCLUDE + """void UserModeWait(void)
{
    u32 top = m68k.a[7];
    gen_store(0xFFFFF62Au, 1, 0x10u);
    m68k.a[7] = m68k.other_sp;
    m68k.other_sp = top;
    m68k.sr &= 0xDFFFu;
    gen_call(0x700u);
}
""",
)
SAVED = Routine(
    "MovemWait",
    """
    4CB8 0006 F62A | movem.w $f62a.w, d1-d2
    4A01           | tst.b d1
    66F6           | bne.b $400
    4E75           | rts
    """,
    _facts(52, 0x400, {"addr": "0xFFFFF62A"}, _SET_FLAG | {"addr": "0xFFFFF62B"}, {"addr": "0xFFFFF62C", "size": 2},
           flag="0xFFFFF62B", live_out_ccr_mask=0x0F),
    _INCLUDE + """void MovemWait(void)
{
    do {
        m68k.d[1] = (u32)(s32)(s16)gen_load(0xFFFFF62Au, 2);
        m68k.d[2] = (u32)(s32)(s16)gen_load(0xFFFFF62Cu, 2);
    } while ((u8)m68k.d[1] != 0u);
    m68k.sr = (u16)((m68k.sr & 0xFFF0u) | 4u);
}
""",
)  # fmt: skip
BYTES = Routine(
    "MovepLook",
    """
    41F8 F62A | lea.l $f62a.w, a0
    0308 0000 | movep.w $0(a0), d1
    4A10      | tst.b (a0)
    66FC      | bne.b $408
    4E75      | rts
    """,
    _facts(56, 0x408, _SET_FLAG, {"addr": "0xFFFFF62C"}, live_out_ccr_mask=0x0F),
    _INCLUDE + """void MovepLook(void)
{
    u32 high = gen_load(0xFFFFF62Au, 1);
    m68k.d[1] = (m68k.d[1] & 0xFFFF0000u) | high << 8 | gen_load(0xFFFFF62Cu, 1);
    m68k.a[0] = 0xFFFFF62Au;
    while (gen_load(m68k.a[0], 1) != 0u) ;
    m68k.sr = (u16)((m68k.sr & 0xFFF0u) | 4u);
}
""",
)
DEVICE_SPLIT = Routine(
    "SplitDevRamPoll",
    """
    2039 00DF FFFE | move.l $dffffe.l, d0
    4A40           | tst.w d0
    66F6           | bne.b $400
    4E75           | rts
    """,
    _facts(48, 0x400, _FIRST_FLAG, {"addr": "0xFFFF0001", "values": [0]}, flag=_FIRST_WORD, device=True,
           live_out_ccr_mask=0x0F, mmio_scripts=[{"addr": 0xDFFFFE, "ready": [0x1234, 0xFEDC, 0x8001]}]),
    _INCLUDE + """void SplitDevRamPoll(void)
{
    u32 value;
    do {
        value = gen_device_rd(0xDFFFFEu, 4);
    } while ((u16)value != 0u);
    m68k.d[0] = value;
    m68k.sr = (u16)((m68k.sr & 0xFFF0u) | 4u);
}
""",
)  # fmt: skip
WRAPPED = Routine(
    "SplitRamRomPoll",
    """
    21F8 FFFE EE90 | move.l $fffe.w, $ee90.w
    4A39 FFFF 0000 | tst.b $ffff0000.l
    66F8           | bne.b $406
    4E75           | rts
    """,
    _facts(68, 0x406, _FIRST_FLAG, {"addr": "0xFFFFFFFE", "size": 2}, flag=_FIRST_WORD, live_out_ccr_mask=0x0F),
    _INCLUDE + """void SplitRamRomPoll(void)
{
    gen_store(0xFFFFEE90u, 4, gen_load(0xFFFFFFFEu, 4));
    while (gen_load(0xFFFF0000u, 1) != 0u) ;
    m68k.sr = (u16)((m68k.sr & 0xFFF0u) | 4u);
}
""",
)
WAITS = (EARLY, TURNS, USER, SAVED, BYTES, DEVICE_SPLIT, WRAPPED)

_LOAD = "gen_load(0xFFFFF62Au, 1)"
_SPIN, _ONCE = f"while ({_LOAD} != 0u) ;", f"(void){_LOAD};"
_FIXED = "{ u32 i; for (i = 0u; i < 4u; ++i) if (" + _LOAD + " == 0u) break; }"
_FEW = r"\d+ calls, not"
_EARLY_STORE = f"    gen_store(0xFFFFEE90u, 1, {_LOAD});\n"
_COPY = "gen_load(0xFFFFFFFEu, 4)"
_PAIR = "m68k.d[2] = (u32)(s32)(s16)gen_load(0xFFFFF62Cu, 2);\n"
_SWAP = "    m68k.a[7] = m68k.other_sp;\n    m68k.other_sp = top;\n"


@dataclass(frozen=True)
class Check:
    """`problems` says what is wrong, and nothing where all is right."""

    name: str
    problems: Callable[[Toolset], Sequence[str]]
    wanted: str = ""
    unwanted: str = ""


def _odd_routine(op: str, name: str) -> Routine:
    """A read at the odd address before the flag, so that the flag is a part of what it asks for."""
    size = {"tst.w": 2, "tst.l": 4}[name]
    return Routine(
        "OddLook", f"{op} F629 | {name} $f629.w\n4E75 | rts",
        _facts(40, BASE, {"addr": "0xFFFFF62A", "values": [0x10]}),
        _INCLUDE + f"void OddLook(void)\n{{\n    (void)gen_load(0xFFFFF629u, {size});\n}}\n",
    )  # fmt: skip


def _harness(folder: os.PathLike, tools: Toolset, routine: Routine, starts: Sequence[Start]) -> Harness:
    spec = routine.spec
    return Harness(folder, tools, routine.rom, [(BASE, one) for one in starts], spec.symbol, spec.defines, vint=spec.vint)


def _odd_looks(tools: Toolset) -> list[str]:
    """The address error comes first: no V-Int, and the flag as it was."""
    found = []
    for op, name in (("4A78", "tst.w"), ("4AB8", "tst.l")):
        routine = _odd_routine(op, name)
        original = M68kOriginal(routine.rom, routine.spec, BASE)
        runs = [run for fill in FILLS for run in original.runs[fill]]
        if any(run.memory or any(one.kind == VINT for one in run.moments) for run in runs):
            found.append(f"{name}: the original takes a V-Int at an odd address")
        starts = [start for fill in FILLS for start in original.starts[fill]]
        with short_temp_dir(f"m68k-odd|{os.getpid()}|{name}") as folder:
            seen = _harness(folder, tools, routine, starts)[routine.source]
            texts = {run.fault for run in runs} | {seen[number].fault for number in range(len(starts))}
        if texts != {"address error: word/long access at odd address 0xfff629"}:
            found.append(f"{name}: it ended with {sorted(map(str, texts))}")
    return found


def _set_start(routine: Routine) -> tuple[M68kOriginal, Start]:
    """A run of it that finds the flag set."""
    original = M68kOriginal(routine.rom, routine.spec, BASE)
    return original, next(one for one in original.starts["zero"] if one.image()[0xF62A])


def _empty_frames(tools: Toolset) -> list[str]:
    """A run without V-Ints of its own has one that only clears the flag, in both, and does not disturb the next."""
    found = []
    for routine in (WAIT, EARLY):
        known, start = _set_start(routine)
        original, reader = Original(routine.rom, routine.spec, BASE, known.flow), Reader(routine.spec)
        starts = [replace(start, frames=()), replace(start, frames=(), looks=()), replace(start, frames=((),)), start]
        runs: list[Run] = [original.run(one) for one in starts]
        with short_temp_dir(f"m68k-empty|{os.getpid()}|{routine.name}") as folder:
            seen = _harness(folder, tools, routine, starts)[routine.source]
            for number, (one, run) in enumerate(zip(starts, runs)):
                reading = original.reading([one], [run])
                ours, theirs = reader.trace(run, one, reading, known.flow.blocks), reader.trace(seen[number], one, reading)
                if text := ours.fault or explained(ours, theirs):
                    found.append(f"{routine.name}, run {number}: {text}")
                if sum(moment.kind == VINT for moment in run.moments) != 1:
                    found.append(f"{routine.name}, run {number}: not one V-Int")
    return found


def _damaged_frames(tools: Toolset) -> list[str]:
    """What the C program is told of a V-Int is changed behind the back of `played`, which would refuse it."""
    found = []
    known, start = _set_start(WAIT)
    for piece in ((0xFFFF, b"\1\2"), (0x10001, b""), (-1, b"\1")):
        try:
            Original(WAIT.rom, WAIT.spec, BASE, known.flow).run(replace(start, frames=((piece,),)))
            found.append(f"the interpreter takes a piece at {piece[0]:#x}")
        except ValueError:
            pass
    start = replace(start, frames=(((0xF604, b"\1\2\3\4"),),), looks=(1,))
    # A run ends with the number of V-Ints, looks, pieces, place, size and data. What is set, counted from the end.
    outside = "a V-Int of the harness writes outside of work RAM"
    changes = [(0, 0, None), (6, 0, None), (3, 0x10001, outside), (2, 0xFFFFFFFF, outside), (2, 0x8000, outside),
               (4, 0x7FFFFFFF, outside), (3, 0xFFFFFFFF, outside), (0, 0, None)]  # fmt: skip
    with short_temp_dir(f"m68k-damaged|{os.getpid()}") as folder:
        harness = _harness(folder, tools, WAIT, [start] * len(changes))
        body, end = harness._input
        data, each = bytearray(body), (len(body) - 8) // len(changes)  # behind the visible range
        for number, (word, value, _) in enumerate(changes):
            if word:
                at = 8 + each * (number + 1) - 4 * word
                data[at : at + 4] = value.to_bytes(4, "little")
        harness._input = bytes(data), end
        seen = harness[WAIT.source]
        for number, (word, value, wanted) in enumerate(changes):
            if seen[number].fault != wanted:
                found.append(f"word -{word} as {value:#x}: {seen[number].fault}")
    return found


def _hold(name: str, wanted: str, new: str) -> Variant:
    return Variant(name, HOLD, ((_SPIN, new),), wanted)


WAIT_FAULTS: dict[str, tuple[Variant, ...]] = {
    "G36_wait_without_its_loop": (
        _hold("one look", "of vint:|calls, not", _ONCE),
        _hold("two looks", "of vint:|calls, not", f"{_ONCE} {_ONCE}"),
        _hold("four looks at most", "of vint:|calls, not", _FIXED),
        _hold("a wrong charge for each turn", "cycles is", f"while ({_LOAD} != 0u) gen_native_charge(24u);"),
        Variant("one look in the callee itself", WAIT,
                (("{\n", "{\n    u32 v;\n"), (f"    {_SPIN}\n    m68k.sr = 0x2304u;\n",
                 f"    v = {_LOAD};\n    m68k.sr = (u16)(0x2304u ^ v);\n")), "0 calls, not 1"),
        Variant("what each turn does, done once", TURNS, (("    do {\n", "    {\n"), ("    } while (", "    }\n    while ("),
                (" != 0u);", " != 0u) ;")), r"ram\+0xee9[01]"),
    ),
    "G37_flag_read_outside_of_the_wait": (
        Variant("a zero in its place", EARLY, ((_EARLY_STORE, "    gen_store(0xFFFFEE90u, 1, 0u);\n"),), r"ram\+0xee90"),
        Variant("behind the wait", EARLY,
                ((_EARLY_STORE, ""), (f"    {_SPIN}\n", f"    {_SPIN}\n{_EARLY_STORE}")), r"ram\+0xee90"),
        Variant("the wait left out", EARLY, ((f"    {_SPIN}\n", ""),), "0 calls, not 1"),
        Variant("the first register of two left out", SAVED,
                (("m68k.d[1] = (u32)(s32)(s16)gen_load(0xFFFFF62Au, 2);\n        " + _PAIR,
                  _PAIR + "        m68k.d[1] = 0u;\n"),), "0 calls, not 1"),
    ),
    "G38_wait_that_the_user_may_not": (
        Variant("a routine that does so", USER, (), f"the original did not end on .*: {_PRIVILEGE}"),
        Variant("the same with one stack for both", USER, ((_SWAP, "    m68k.other_sp += top & 0u;\n"),),
                f"the original did not end on .*: {_PRIVILEGE}"),
        Variant("C that leaves the supervisor's mode", PAUSE,
                (("    gen_call(0x700u);", "    m68k.sr &= 0xDFFFu;\n    gen_call(0x700u);"),), f"it failed: {_PRIVILEGE}"),
    ),
    "G39_long_of_which_a_word_is_the_flag": (
        Variant("no loop around a device and the flag", DEVICE_SPLIT,
                (("    do {\n", "    {\n"), ("    } while ((u16)value != 0u);\n", "    }\n")), _FEW),
        Variant("a word of the flag for the one at address 0", WRAPPED,
                ((_COPY, "(gen_load(0xFFFFFFFEu, 2) << 16 | gen_load(0xFFFF0000u, 2))"),), r"ram\+0xee9"),
    ),
}  # fmt: skip

WAIT_CLEAN: dict[str, tuple[Variant | Check, ...]] = {
    "PC19_looks_for_the_frame": (
        _hold("with a charge for each turn", "", f"while ({_LOAD} != 0u) gen_native_charge(22u);"),
        Variant("before the wait too", EARLY, (), ""),
        Variant("with work in each turn", TURNS, (), ""),
        Variant("by movem", SAVED, (), ""),
        Variant("by movep", BYTES, (), ""),
        Variant("a device and the flag in one", DEVICE_SPLIT, (), ""),
        Variant("a device and the flag in two", DEVICE_SPLIT,
                (("gen_device_rd(0xDFFFFEu, 4)", "gen_device_rd(0xDFFFFEu, 2) << 16;\n        value |= gen_load(0xE00000u, 2)"),), ""),
        Variant("not at address 0", WRAPPED, (), ""),
        Variant("not at address 0, in two", WRAPPED, ((_COPY, "gen_load(0xFFFFFFFEu, 2) << 16 | gen_load(0u, 2)"),), ""),
    ),
    "PC20_frames_from_any_input": (
        Check("none at an odd address", _odd_looks),
        Check("runs without frames", _empty_frames),
        Check("frames that are damaged", _damaged_frames),
    ),
}  # fmt: skip
