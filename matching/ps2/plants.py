"""Known faults that `ps2-verify` must reject, on a made-up program, and correct inputs that it must accept.

With a compiler for the PlayStation 2 on the machine, one real source is compiled as well: what the
compiler wrote is put into a program, and then the same source must match and a changed one must not.
"""
from __future__ import annotations

import dataclasses
import struct
from typing import Callable, Mapping, Sequence

from compilers.ps2.drivers import check_flags, compile_source, find_compiler, ps2_compiler_ids
from core.schema import RelocSite
from formats import FormatError
from formats.base import SectionView, SymbolDef
from formats.object_unit import ObjectUnit
from formats.ps2 import OVERLAY_HEADER, Ps2Program, overlays_in, parse_program
from matching.multi_ver import CompilerUnavailable
from matching.ps2.source import lint_problems
from matching.ps2.verify import CONTENT, FIELD, INSTRUCTION, SIZE, TARGET, Verdict, verify_function
from symbols.ps2.fixture import (
    A0, A1, AT, BASE, GP, NOP, RETURN, SLOT, SP, V0, V1, ZERO, Layout, Piece, addiu, addu, beq, call, container, elf,
    high, imm, lui, lw, overlay,
)  # fmt: skip

Results = tuple[dict[str, bool], dict[str, bool]]
Site = tuple[float, str, str]  # word, kind, name
CASES, SMALL_DATA = 4, 0x20
GLOBAL = BASE + 0x8000  # what $gp holds in the made-up program
CALLEES = ("helper", "stranger")
SOURCE = b"int far(int);\nint near(int a, int b) { return far(a + 3) * b + 7; }\n"


def _body(at: Mapping[str, int], own: int) -> list[int]:
    """A call, a word of data, a string, small data and a `switch`; zeros where `at` has nothing."""
    small = at["small"] - GLOBAL if at["small"] else 0
    return [
        addiu(SP, SP, -16), call(at["helper"]), NOP, lui(A1, high(at["value"])), lw(A1, at["value"] + 4 * bool(own), A1),
        lui(A0, high(at["text"])), addiu(A0, A0, at["text"]), lw(V1, small, GP), call(at["stranger"]), NOP,
        imm(11, AT, V0, CASES), beq(AT, ZERO, 9), lui(V1, high(at["table"])), addiu(V1, V1, at["table"]),
        addu(V0, V0, V1), lw(V0, 0, V0), V0 << 21 | 8, NOP, addiu(V0, ZERO, 1), addiu(V0, ZERO, 2), addiu(V0, ZERO, 3),
        RETURN, addiu(SP, SP, 16),
    ]  # fmt: skip


SITES: tuple[Site, ...] = (
    (1, "R_MIPS_26", "helper"), (3, "R_MIPS_HI16", "value"), (4, "R_MIPS_LO16", "value"), (5, "R_MIPS_HI16", "@1"),
    (6, "R_MIPS_LO16", "@1"), (7, "R_MIPS_GPREL16", "small"), (8, "R_MIPS_26", "stranger"),
    (12, "R_MIPS_HI16", "@2"), (13, "R_MIPS_LO16", "@2"),
)  # fmt: skip
_TEXT = b"made up\0"


def _table(own: int) -> list[int]:
    return [own + 4 * (18 + case % 3) for case in range(CASES)]


def _layout() -> Layout:
    names = ("own", "helper", "stranger", "other", "value", "text", "table", "small")
    words = list(struct.unpack("<2I", _TEXT))
    return Layout([
        Piece("own", lambda at, va: _body({name: at.get(name, BASE) for name in names}, va)),
        Piece("helper", lambda at, va: [RETURN, addiu(V0, A0, 1)]),
        Piece("stranger", lambda at, va: [RETURN, addiu(V0, A0, 2)]),
        Piece("other", lambda at, va: [RETURN, addiu(V0, A0, 3)]),
        Piece("value", lambda at, va: [5, 6]),
        Piece("text", lambda at, va: words),
        Piece("table", lambda at, va: _table(at.get("own", va))),
        Piece("small", lambda at, va: [9, 9]),
    ], BASE)  # fmt: skip


def _unit(
    words: Sequence[int], sites: Sequence[Site], text: bytes = _TEXT, cases: Sequence[int] | None = None,
) -> ObjectUnit:  # fmt: skip
    code = struct.pack(f"<{len(words)}I", *(word & 0xFFFFFFFF for word in words))
    cases = _table(0) if cases is None else cases
    table = struct.pack(f"<{len(cases)}I", *cases)

    def section(index: int, name: str, data: bytes, executable: bool = False) -> SectionView:
        return SectionView(index, name, 0, len(data), 0, data, executable)

    def symbol(name: str, index: int | None, size: int, kind: str = "external", function: bool = False) -> SymbolDef:
        names = {1: ".text", 2: ".rodata", 3: ".rodata1"}
        return SymbolDef(name, names.get(index), index, 0, 0, size, kind, function)

    outside = {name for _, _, name in sites} - {"own", "@1", "@2"}
    symbols = [symbol("own", 1, len(code), function=True), symbol("@1", 2, len(text), "static"),
               symbol("@2", 3, len(table), "static"), *(symbol(name, None, 0) for name in sorted(outside))]  # fmt: skip
    relocs = {
        1: tuple(RelocSite(int(4 * at), kind, "extern", name) for at, kind, name in sites),
        3: tuple(RelocSite(4 * at, "R_MIPS_32", "extern", "own") for at in range(len(cases))),
    }
    sections = (section(1, ".text", code, True), section(2, ".rodata", text), section(3, ".rodata1", table))
    return ObjectUnit("elf", "mips_32_le", "little", sections, tuple(symbols), relocs)


class _Case:
    """The made-up program, and the object of the source that it was made from."""

    def __init__(self) -> None:
        self.layout = _layout()
        self.places = self.layout.places
        overlays = overlays_in(container(overlay(1, 3, "first.bin"), overlay(2, 5, "second.bin")))
        slots = [(SLOT, part.size) for part in overlays]
        program = parse_program(elf(self.layout.data, slots), overlays)
        self.program = dataclasses.replace(program, gp=GLOBAL)
        self.known = {name: frozenset((self.places[name],)) for name in ("own", "helper", "value", "small", "other")}
        nothing = dict.fromkeys((*CALLEES, "value", "text", "table", "small"), 0)
        self.words = _body(nothing, 0)
        self.words[4] |= 4  # the second word of `value`

    def judge(
        self, *, words: Mapping[int, int] | None = None, sites: Sequence[Site] = SITES, size: int = 0,
        known: Mapping[str, frozenset[int]] | None = None, program: Ps2Program | None = None, longer: Sequence[int] = (),
        **parts: object,
    ) -> Verdict:  # fmt: skip
        code = [(words or {}).get(at, word) for at, word in enumerate(self.words)]
        unit = _unit([*code, *longer], sites, **parts)
        return verify_function(unit, "own", program or self.program, self.places["own"], size or self.layout.sizes["own"],
                               self.known if known is None else known)  # fmt: skip


def _renamed(word: int, kind: str = "", name: str = "") -> tuple[Site, ...]:
    return tuple((at, kind or k, name or n) if at == word else (at, k, n) for at, k, n in SITES)


def _without(*words: int) -> tuple[Site, ...]:
    return tuple(site for site in SITES if site[0] not in words)


def _comparing() -> Results:
    case = _Case()
    places, known = case.places, case.known
    good = case.judge()
    unknown = {name: at for name, at in known.items() if name != "helper"}

    def passes(kind: str, verdict: Verdict) -> bool:
        """Whether a fault goes through, or is refused for another reason than its own."""
        return verdict.accepted or kind not in verdict.kinds

    def leading_to(place: int, name: str = "away", **parts: object) -> Verdict:
        """The program calls `place` where it called `helper`."""
        main, at = case.program.main, places["own"] + 4 - case.program.main.va
        data = main.data[:at] + struct.pack("<I", call(place)) + main.data[at + 4 :]
        moved = dataclasses.replace(case.program, main=dataclasses.replace(main, data=data))
        return case.judge(sites=_renamed(1, name=name), program=moved, **parts)

    first = case.program.overlays[0]
    away = leading_to(first.text[0])
    swapped = _table(0)
    swapped[0], swapped[1] = swapped[1], swapped[0]
    faults = {
        "another constant": passes(INSTRUCTION, case.judge(words={18: addiu(V0, ZERO, 9)})),
        "another register": passes(INSTRUCTION, case.judge(words={14: addu(V0, V1, V0)})),
        "another register beside a relocated field": passes(INSTRUCTION, case.judge(words={6: addiu(A0, A1, 0)})),
        "a missing instruction": passes(SIZE, case.judge(size=case.layout.sizes["own"] + 4)),
        "an instruction too many": passes(SIZE, case.judge(longer=[NOP])),
        "a call of another known function": passes(TARGET, case.judge(sites=_renamed(1, name="other"))),
        "a call into the middle of the function": passes(TARGET, case.judge(words={1: call(4)})),
        "a call of itself that leads elsewhere": passes(TARGET, case.judge(sites=_renamed(1, name="own"))),
        "another word of the data": passes(TARGET, case.judge(words={4: lw(A1, 0, A1)})),
        "another variable in small data": passes(TARGET, case.judge(sites=_renamed(7, name="value"))),
        "one unknown name at two places": passes(TARGET, case.judge(sites=_renamed(1, name="stranger"), known=unknown)),
        "an unknown name at the place of a known one": passes(TARGET, case.judge(sites=_renamed(1, name="stranger2"))),
        "two names of the source at one place": passes(
            TARGET, case.judge(known={**known, "helper": known["value"], "value": known["helper"]})),
        "the function itself at another address": passes(TARGET, case.judge(known={**known, "own": known["other"]})),
        "another string": passes(CONTENT, case.judge(text=b"made uq\0")),
        "a longer string": passes(CONTENT, case.judge(text=_TEXT + b"more\0\0\0\0")),
        "two cases of a switch changed over": passes(TARGET, case.judge(cases=swapped)),
        "a call of what no overlay has": passes(TARGET, leading_to(max(part.end for part in case.program.overlays) + 0x100)),
        "a call into the data of the overlays": passes(TARGET, leading_to(max(part.text[1] for part in case.program.overlays))),
        "a known function in the place of an overlay": passes(TARGET, leading_to(first.text[0], "helper")),
        "an upper half without a lower half": passes(FIELD, case.judge(sites=_without(4), words={4: 0x8CA50000 | (places["value"] + 4) & 0xFFFF})),
        "a lower half without an upper half": passes(FIELD, case.judge(sites=_without(3), words={3: lui(A1, high(places["value"]))})),
        "halves of two names": passes(FIELD, case.judge(sites=_renamed(3, name="small"))),
        "a relocation on an instruction without that field": passes(FIELD, case.judge(sites=(*SITES, (18, "R_MIPS_26", "helper")))),
        "a relocation that is not supported": passes(FIELD, case.judge(sites=_renamed(6, kind="R_MIPS_PC16"))),
        "a relocation across two instructions": passes(FIELD, case.judge(sites=(*SITES, (18.5, "R_MIPS_26", "helper")))),
        "small data without a known $gp": passes(FIELD, case.judge(program=dataclasses.replace(case.program, gp=None))),
        "a constant instead of a relocated field": passes(INSTRUCTION, case.judge(sites=_without(1))),
    }  # fmt: skip
    controls = {
        "the function that the program was made from": good.accepted,
        "an unknown callee is accepted and listed": dict(good.unproven) == {"stranger": places["stranger"]},
        "a call of an overlay is accepted and listed": away.accepted and away.unproven.get("away") == first.text[0],
        "the same without any known name": case.judge(known={}).accepted,
        "then every name is listed": set(case.judge(known={}).unproven) == {"helper", "value", "small", "stranger"},
    }
    return faults, controls


def _refuses(action: Callable[[], object], *kinds: type[Exception]) -> bool:
    try:
        action()
    except kinds:
        return True
    return False


def _overlays() -> Results:
    """The same address in two overlays."""
    case = _Case()
    va = SLOT + OVERLAY_HEADER
    first, second = case.program.overlays
    words = first.words(va, first.stored_end)
    end = next(at for at, word in enumerate(words) if word == RETURN) + 2
    unit = _unit(words[:end], ())

    def judge(part: str) -> Verdict:
        return verify_function(unit, "own", case.program, va, 4 * end, {}, part)

    faults = {
        "a function of the other overlay": judge(second.name).accepted,
        "an address of two overlays without saying which": not _refuses(lambda: judge(""), FormatError),
    }
    return faults, {"a function of the overlay that is named": judge(first.name).accepted}


def _sources() -> Results:
    faults = {
        f"a source with {title}": not lint_problems(text, "made_up.c", {})
        for title, text in {
            "an assembler function": "asm void f(void) { nop }\n",
            "an assembler block": "void f(void) { asm { nop } }\n",
            "GNU assembler": 'void f(void) { __asm__("nop"); }\n',
        }.items()
    }
    faults["a header with assembler"] = not lint_problems('#include "a.h"\n', "made_up.c", {"a.h": "asm void f(void) { nop }\n"})
    for flag in ("-prefix", "-o", "@list", "-Ielsewhere", "-include"):
        faults[f"the flag {flag}"] = not _refuses(lambda flag=flag: check_flags((flag,)), ValueError)
    controls = {
        "a plain source": not lint_problems(SOURCE.decode(), "made_up.c", {}),
        "the usual flags": not _refuses(lambda: check_flags(("-O3,p", "-inline", "off")), ValueError),
    }
    return faults, controls


def _real_compile() -> Results:
    """What a compiler makes of `SOURCE`, put into a program and judged again."""
    for compiler in ps2_compiler_ids():
        try:
            find_compiler(compiler)
            unit = compile_source(compiler, SOURCE, "made_up.c", ("-O3,p",))
        except CompilerUnavailable:
            continue
        break
    else:
        return {}, {}
    own = unit.symbol("near")
    code = next(section for section in unit.sections if section.index == own.section_index).data
    words = list(struct.unpack_from(f"<{own.size // 4}I", code, own.offset))
    far = BASE + 4 * len(words) + 64
    for site in unit.relocs_by_section[own.section_index]:
        words[(site.offset - own.offset) // 4] |= call(far) & 0x03FFFFFF
    image = struct.pack(f"<{len(words)}I", *words).ljust(own.size + 256, b"\0")
    program = parse_program(elf(image, []))
    known = {"near": frozenset((BASE,)), "far": frozenset((far,))}

    def judge(source: bytes, places: Mapping[str, frozenset[int]] = known) -> bool:
        made = compile_source(compiler, source, "made_up.c", ("-O3,p",))
        return verify_function(made, "near", program, BASE, own.size, places).accepted

    faults = {
        f"{compiler}: a source with another constant": judge(SOURCE.replace(b"+ 7", b"+ 8")),
        f"{compiler}: a source that adds the other way round": judge(SOURCE.replace(b"* b + 7", b"+ b * 7")),
        f"{compiler}: a callee at another address": judge(SOURCE, {**known, "far": frozenset((far + 8,))}),
    }
    return faults, {f"{compiler}: the source itself": judge(SOURCE)}


def run_plants() -> Results:
    faults: dict[str, bool] = {}
    controls: dict[str, bool] = {}
    for title, run in (("compare", _comparing), ("overlay", _overlays), ("source", _sources), ("compile", _real_compile)):
        bad, good = run()
        faults.update({f"{title}: {name}": accepted for name, accepted in bad.items()})
        controls.update({f"{title}: {name}": accepted for name, accepted in good.items()})
    return faults, controls
