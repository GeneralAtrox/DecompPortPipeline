"""`dp.py m68k-verify --plant`: wrong C that the MC68000 judge has to refuse, and right C that it must not.

Each fault is one of the routines of `m68k_plant_controls` or `m68k_plant_code` with a small change;
those of `m68k_plant_escapes` hide what they do, and `m68k_plant_gate`, `m68k_plant_frames` and
`m68k_plant_waits` have right C beside their faults.
It counts as rejected only when the judge gives the reason that belongs to it.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from matching.m68k_msvc import Toolset, installed_toolset
from matching.m68k_plant_code import BASE, BYTE_STACK, CAMERA, LONG_SUB, POINTER, STREAM, Routine, Variant
from matching.m68k_plant_controls import CONTROLS, SPRITES, STRIP, VBLANK, WAVE
from matching.m68k_plant_escapes import ESCAPES
from matching.m68k_plant_frames import FRAME_CLEAN, FRAME_FAULTS
from matching.m68k_plant_gate import CLEAN, GATE_FAULTS
from matching.m68k_plant_waits import WAIT_CLEAN, WAIT_FAULTS, Check
from matching.m68k_vectors import synthesize_m68k_vectors
from matching.m68k_verify import M68kVerifyReport, judge_compiled, verify_m68k_routine
from symbols.plant_report import PlantReport, judge_plants

_AT_ONCE = 2


@dataclass(frozen=True)
class Outcome:
    variant: Variant | Check
    accepted: bool
    texts: tuple[str, ...]

    @property
    def problem(self) -> str | None:
        """Why this does not count as rejected."""
        if self.accepted:
            return "accepted"
        if not self._line(self.variant.wanted):
            return f"no reason says /{self.variant.wanted}/"
        if self.variant.unwanted and (line := self._line(self.variant.unwanted)):
            return f"rejected for something else too: {line}"
        return None

    def _line(self, pattern: str) -> str | None:
        return next((text for text in self.texts if re.search(pattern, text)), None)

    @property
    def shown(self) -> str:
        """The reason that belongs to the fault, or else the first."""
        return self._line(self.variant.wanted) or next(iter(self.texts), "no error")


def _overfit() -> tuple[tuple[str, str], ...]:
    """A routine that is right only for the inputs that a worker may see."""
    inputs = [one.arguments for one in synthesize_m68k_vectors(CAMERA.spec, BASE) if one.group == "dev"]
    lines = [
        f"    if (first == {number:#x}u && x == {int.from_bytes(x, 'big'):#x}u"
        f" && y == {int.from_bytes(y, 'big'):#x}u) return 1u;"
        for number, x, y, _ in inputs
    ]
    known = "\n".join(["static u32 is_known(u32 first, u32 x, u32 y)", "{", *lines, "    return 0u;", "}"])
    start = "void CameraSum(void)"
    test = "    if (!is_known(m68k.d[0] & 0xFFFFu, gen_load(0xFFFFEE80u, 2), gen_load(0xFFFFEE82u, 2))) sum ^= 1u;\n"
    store = "    set_word(&m68k.d[0], sum);\n"
    return (start, f"{known}\n\n{start}"), (store, test + store)


_CULL_TEST = "if ((u16)m68k.d[2] <= 0x60u)"
_ENTRY_A = """    if (m68k.pc == 0x400u) {
        if (gen_load(0xFFFFF600u, 1) == 0x34u) {
            gen_native_charge(46u);
            leave_interrupt();
            return;
        }
        gen_native_charge(24u);
    }
"""
_VDP_LONG = "    gen_device_wr(0xC00004u, 4, gen_load(0xFFFFF610u, 4));\n"
_VDP_WORD = "    gen_device_wr(0xC00004u, 2, 0x8174u);\n"
_VDP_HALVES = """    gen_device_wr(0xC00004u, 2, gen_load(0xFFFFF612u, 2));
    gen_device_wr(0xC00004u, 2, gen_load(0xFFFFF610u, 2));
"""
_PUT = "gen_store(m68k.a[6], 2, value);"
_MASK = "            set_word(&m68k.d[2], m68k.d[2] & 0x1FFu);\n"
_FIRST_SEEN, _KEPT_SEEN = "        gen_observe(0x416u);\n", "            gen_observe(0x418u);\n"
_LEFT = "left = m68k.d[4] & 0xFFFFu;"
_FROM_FRAME = "    m68k.sr = (u16)gen_load(m68k.a[7], 2);\n"
_REST_OF_FRAME = "    m68k.pc = gen_load(m68k.a[7] + 2u, 4);\n    m68k.a[7] += 6u;\n"
_NO_FRAME = "    if (m68k.pc == 0u) m68k.sr = 0x2600u;\n"
_STORE_SUM = "    set_word(&m68k.d[0], sum);\n"

FAULTS: dict[str, tuple[Variant, ...]] = {
    "G1_upper_word_clobber": (
        Variant("counter cut to a word", SPRITES,
                (("set_word(&m68k.d[7], m68k.d[7] - 1u);", "m68k.d[7] = (u16)(m68k.d[7] - 1u);"),), r"\bd7 is 0x"),
        Variant("byte load over the swapped word", WAVE,
                (("set_word(&value, wave_height(step) + m68k.d[1]);", "value = (u16)(wave_height(step) + m68k.d[1]);"),),
                r"ram\+0xee|\bd0 is 0x"),
    ),
    "G2_missing_sign_extension": (
        Variant("movea.w", POINTER, (("(u32)(s32)(s16)gen_load", "gen_load"),), r"\ba0 is 0xb0"),
        Variant("movem.w", STRIP, (("first = widened(m68k.d[4])", "first = m68k.d[4] & 0xFFFFu"),), r"\bd4 is 0x"),
    ),
    "G3_wrong_condition_codes": (
        Variant("move clears X", LONG_SUB, (("m68k.sr & 0xFF10u", "m68k.sr & 0xFF00u"),), r"\bccr is 0x"),
        Variant("V from the carry", STRIP, (("if ((source ^ sum) & 0x8000u) codes |= 2u;",
                                             "if (source & 0x8000u) codes |= 2u;"),), r"\bccr is 0x"),
    ),
    "G4_signed_unsigned_branch": (
        Variant("bls as ble", SPRITES, ((_CULL_TEST, "if ((s16)m68k.d[2] <= 0x60)"),), "call|writes|state|at the end"),
        Variant("bcc as bge", WAVE, (("(u8)gen_load(0xFFFFB005u, 1) >= 6u", "(s8)gen_load(0xFFFFB005u, 1) >= 6"),),
                "call|writes"),
    ),
    "G5_host_byte_order": (
        Variant("pointer into ram[]", SPRITES, ((_PUT, "*(u16 *)&ram[m68k.a[6] & 0xFFFFu] = (u16)value;"),),
                r"raw host pointer cast into ram\[\]"),
        Variant("bytes in reverse", SPRITES, ((_PUT, "gen_store(m68k.a[6], 1, value);\n"
                                               "    gen_store(m68k.a[6] + 1u, 1, value >> 8);"),), "ram"),
        Variant("words of a long in reverse", WAVE,
                (("gen_store(out, 4, value);", "gen_store(out, 4, value << 16 | value >> 16);"),), "ram"),
    ),
    "G6_wrong_device_transfers": (
        Variant("bus not released", VBLANK, (("    gen_device_wr(0xA11100u, 2, 0u);\n", ""),), "mmio_w"),
        Variant("two control words swapped", VBLANK, ((_VDP_LONG + _VDP_WORD, _VDP_WORD + _VDP_LONG),), "mmio_w"),
        Variant("a long as two reversed words", VBLANK, ((_VDP_LONG, _VDP_HALVES),), "mmio_w"),
        Variant("a word sent twice", VBLANK, ((_VDP_WORD, _VDP_WORD * 2),), "mmio_w"),
    ),
    "G7_observer_misplaced": (
        Variant("after the mask", SPRITES, ((_KEPT_SEEN + _MASK, _MASK + _KEPT_SEEN),), "observe:0x"),
        Variant("after the roll-back", SPRITES,
                ((_FIRST_SEEN, ""), ("m68k.a[6] -= 2u;\n", "m68k.a[6] -= 2u;\n    " + _FIRST_SEEN),
                 (_KEPT_SEEN, "    " + _FIRST_SEEN + _KEPT_SEEN)), "observe:0x"),
        Variant("on one path only", SPRITES,
                ((_FIRST_SEEN, ""), (_KEPT_SEEN, "    " + _FIRST_SEEN + _KEPT_SEEN)), "observe:0x"),
        Variant("never", SPRITES, ((_FIRST_SEEN, ""),), r"the observer at 0x416 is never told"),
    ),
    "G8_skipped_entry": (
        Variant("first entry ignored", VBLANK, ((_ENTRY_A, ""),), "entry 0x400: ", "entry 0x408: "),
        Variant("second entry taken for the first", VBLANK, (("if (m68k.pc == 0x400u) {", "{"),),
                "entry 0x408: ", "entry 0x400: "),
    ),
    "G9_loop_bound": (
        Variant("ends at zero, not below", SPRITES, (("(s16)m68k.d[7] < 0", "(s16)m68k.d[7] <= 0"),),
                "call|writes|state|at the end"),
        Variant("dbra once too few", SPRITES, (("while (left != 0u)", "while (left > 1u)"),),
                "call|writes|state|at the end"),
    ),
    "G10_clobbered_register": (
        Variant("d3 as scratch", SPRITES, ((_LEFT, f"m68k.d[3] = m68k.d[4] & 0xFFFFu;\n        {_LEFT}"),),
                r"\bd3 is 0x"),
        Variant("a5 put back into a5", STRIP, (("m68k.a[6] = m68k.a[5];", "m68k.a[5] += 0u;"),), r"\ba6 is 0x"),
    ),
    "G11_wrong_exit": (
        Variant("rts for rte", VBLANK, ((_FROM_FRAME + _REST_OF_FRAME, _NO_FRAME),), r"\ba7 is 0x.*exit_kind is"),
        Variant("status not restored", VBLANK, ((_FROM_FRAME, ""),), r"sr_sys is 0x"),
        Variant("interrupts left masked", VBLANK, (("    m68k.sr = 0x2300u;\n", ""),), r"sr_sys is 0x26"),
        Variant("a pop before the tail jump", VBLANK,
                (("        m68k.pc = 0x1E7Au;\n", "        m68k.pc = 0x1E7Au;\n        m68k.a[7] += 4u;\n"),), r"\ba7 is 0x"),
    ),
    "G12_wrong_cycles": (
        Variant("an average", WAVE, (("gen_native_charge(550u)", "gen_native_charge(300u)"),), r"at the end cycles is"),
        Variant("one iteration's worth", SPRITES, (("gen_native_charge(84u);", "gen_native_charge(94u);"),),
                r"cycles is"),
        Variant("beyond the limit", WAVE, (("gen_native_charge(550u)", "gen_native_charge(127858u)"),), r"cycles is 0x1f372"),
        Variant("none", WAVE, (("        gen_native_charge(42u);\n", ""), ("    gen_native_charge(550u);\n", "")),
                "gen_native_charge is never used"),
    ),
    "G13_odd_address": (
        Variant("a byte popped as one", BYTE_STACK, (("m68k.a[7] += 2u;", "m68k.a[7] += 1u;"),), r"address error|\ba7 is 0x"),
        Variant("a word at an odd address", BYTE_STACK, (("gen_load(m68k.a[0], 2)", "gen_load(m68k.a[0] + 1u, 2)"),),
                "address error"),
    ),
    "G14_undeclared_input_or_overfit": (
        Variant("memory nobody wrote", CAMERA,
                ((_STORE_SUM, "    if (gen_load(0xFFFFEE86u, 1) != 0u) sum ^= 1u;\n" + _STORE_SUM),),
                "vectors differ once unwritten memory holds junk", r"\d+ of 96 vectors differ"),
        Variant("a register nobody set", CAMERA, ((_STORE_SUM, "    if (m68k.d[5] != 0u) sum ^= 1u;\n" + _STORE_SUM),),
                "vectors differ once unwritten memory holds junk", r"\d+ of 96 vectors differ"),
        Variant("right for the dev vectors", CAMERA, _overfit(), ": hidden: ", ": dev: "),
        Variant("a door that no vector opens", CAMERA,
                ((_STORE_SUM, "    if (m68k.d[5] == 0x12345678u) sum = 7u;\n" + _STORE_SUM),),
                "wrong versions would pass too", "vectors differ"),
    ),
    **ESCAPES,
    **GATE_FAULTS,
    **FRAME_FAULTS,
    **WAIT_FAULTS,
    "G40_stale_callee_outputs": (
        Variant("first result reused", STREAM, (("    gen_call(0x700u);\n}",
                "    gen_call(0x700u);\n    m68k.d[0] = m68k.a[0];\n}"),), r"\bd0 is 0x"),
        Variant("caller CCR assumed preserved", STREAM, (("    m68k.a[0] = m68k.d[0];\n    gen_call(0x700u);",
                "    m68k.a[0] = m68k.d[0];\n    u16 saved = m68k.sr;\n    gen_call(0x700u);\n    m68k.sr = saved;"),),
                r"\bccr is 0x"),
    ),
}  # fmt: skip


@dataclass(frozen=True)
class M68kPlantResult:
    report: PlantReport
    faults: dict[str, tuple[Outcome, ...]]
    controls: dict[str, M68kVerifyReport] = field(default_factory=dict)
    clean: dict[str, tuple[Outcome, ...]] = field(default_factory=dict)  # small changes that keep it right

    @property
    def passed(self) -> bool:
        return self.report.passed

    def as_json(self) -> dict:
        report = self.report
        return {
            "passed": self.passed, "planted": report.planted, "rejected": report.rejected,
            "survived": list(report.survived), "controls": report.controls,
            "refused_controls": list(report.refused_controls),
            "faults": {
                name: [{"variant": one.variant.name, "reason": one.shown, "problem": one.problem} for one in outcomes]
                for name, outcomes in self.faults.items()
            },
            "clean": {
                name: [{"variant": one.variant.name, "refused": [] if one.accepted else list(one.texts)} for one in found]
                for name, found in self.clean.items()
            },
            "control_timings_ms": {
                name: {key: round(value, 1) for key, value in one.timings.items()}
                for name, one in self.controls.items()
            },
        }  # fmt: skip


def run_planted_self_test(tools: Toolset | None = None) -> M68kPlantResult:
    """Raises CompilerUnavailable: without a compiler nothing is proven."""
    tools = tools or installed_toolset()

    def judged(routine: Routine) -> M68kVerifyReport:
        return verify_m68k_routine(routine.rom, routine.spec, routine.source, tools=tools)

    def tried(variant: Variant | Check) -> Outcome:
        if isinstance(variant, Check):
            texts = tuple(variant.problems(tools))
            return Outcome(variant, not texts, texts)
        judge = judge_compiled if variant.is_compiled_only else verify_m68k_routine
        found = judge(variant.routine.rom, variant.spec, variant.source, tools=tools, **variant.limits)
        return Outcome(variant, found.accepted, tuple(found.texts))

    right = CLEAN | FRAME_CLEAN | WAIT_CLEAN | {
        "PC21_signed_input_and_two_calls": (Variant("use each result", STREAM, (), ""),),
    }
    planted = FAULTS | right
    with ThreadPoolExecutor(_AT_ONCE) as pool:
        controls = pool.map(judged, CONTROLS.values())
        outcomes = iter(list(pool.map(tried, [variant for each in planted.values() for variant in each])))
        found = {name: tuple(next(outcomes) for _ in each) for name, each in planted.items()}
        known = dict(zip(CONTROLS, controls))
    faults, clean = ({name: found[name] for name in names} for names in (FAULTS, right))
    report = judge_plants(
        {name: any(one.problem for one in outcomes) for name, outcomes in faults.items()},
        {name: one.accepted for name, one in known.items()}
        | {name: all(one.accepted for one in outcomes) for name, outcomes in clean.items()},
    )
    return M68kPlantResult(report, faults, known, clean)
