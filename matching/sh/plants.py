"""Faults in compiled SuperH files and in their C, each of which must be refused with its own error.

A fault counts as refused only if every variant of it gives the expected errors where they belong.
Correct files must be accepted, or a checker that refuses everything would pass.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Callable, Mapping

from formats import FormatError
from formats.elf import parse_elf_object
from formats.sysrof import parse_sysrof_object
from matching.sh import fixtures as fx
from matching.sh.fixtures import BSS, DATA, Content, Fixture, Reloc, patched, words
from matching.sh.closing_plants import CLOSING_CONTROLS, CLOSING_FAULTS
from matching.sh.confirm_plants import CONFIRM_CONTROLS, CONFIRM_FAULTS
from matching.sh.gate_plants import GATE_CONTROLS, GATE_FAULTS
from matching.sh.outcomes import (
    ACTOR,
    SOURCE,
    STATE,
    Outcome,
    changed,
    judged,
    lint,
    linted,
    with_content,
)
from matching.sh.recheck_plants import RECHECK_CONTROLS, RECHECK_FAULTS
from matching.sh.review_plants import REVIEW_CONTROLS, REVIEW_FAULTS
from matching.sh.standin import verify_with_standins
from matching.sh.verify import (
    ENDIAN,
    ILLEGAL_SLOT,
    JUMPTABLE,
    LAYOUT,
    OPCODE,
    PADDING,
    POOL16,
    POOL32,
    RELOC,
    SIZE,
    UNMAPPED,
    ShReport,
    swap_halfwords,
)
from projects.sh2.lint import (
    DUPLICATE_TYPE,
    INLINE_ASM,
    INTRINSIC_HASH,
    INTRINSICS_HEADER,
    lint_object,
)
from symbols.plant_report import PlantReport, judge_plants


@dataclass(frozen=True)
class ShPlantResult:
    report: PlantReport
    faults: Mapping[str, tuple[Outcome, ...]]
    controls: Mapping[str, tuple[str, ...]]  # what was wrong with each, if anything

    @property
    def passed(self) -> bool:
        return self.report.passed

    def as_json(self) -> dict:
        return {
            "passed": self.passed,
            "planted": self.report.planted,
            "rejected": self.report.rejected,
            "survived": list(self.report.survived),
            "controls": self.report.controls,
            "refused_controls": list(self.report.refused_controls),
            "faults": {
                name: [
                    {"variant": o.variant, "codes": list(o.codes), "missing": list(o.missing)}
                    for o in outcomes
                ]
                for name, outcomes in self.faults.items()
            },
            "control_errors": {name: list(errors) for name, errors in self.controls.items()},
        }


def _retargeted(fixture: Fixture, offset: int, name: str, addend: int) -> ShReport:
    relocs = tuple(
        Reloc(offset, name, addend) if reloc.offset == offset else reloc
        for reloc in fixture.content.relocs
    )
    return with_content(fixture, relocs=relocs)


# Faults in the compiled file


def _mutated_opcode() -> list[Outcome]:
    switch, leaf = fx.shc_switch(), fx.shc_leaf()
    return [
        judged("cmp/hi for cmp/hs", changed(switch, {6: words("3412")}), OPCODE, at=6),
        judged("another register", changed(leaf, {0x0E: words("2132")}), OPCODE, at=0x0E),
        judged("one more to add", changed(fx.gnu_loop(), {0x12: words("70FE")}), OPCODE, at=0x12),
    ]


def _wrong_const32() -> list[Outcome]:
    return [judged("plus one", changed(fx.shc_leaf(), {0x18: words("00012346")}), POOL32, at=0x18)]


def _wrong_const16() -> list[Outcome]:
    leaf = fx.shc_leaf()
    # A reader that rounds a `mov.w` down to four bytes takes the constant at 0x10 for that at 0x12.
    rounded = changed(leaf, {0x12: leaf.content.code[0x10:0x12]})
    return [
        judged("plus one", changed(leaf, {0x12: words("012D")}), POOL16, at=0x12),
        judged("rounded to four bytes", rounded, POOL16, at=0x12),
    ]


def _swapped_slot() -> list[Outcome]:
    leaf, loop = fx.shc_leaf(), fx.gnu_loop()
    codes = (OPCODE, ILLEGAL_SLOT)
    return [
        judged("rts and its slot", changed(leaf, {0x0C: words("2122 000B")}), OPCODE, at=0x0C),
        judged("bf/s and its slot", changed(loop, {0x16: words("2102 8FF6")}), *codes, at=0x16),
        judged("mov.l @(d,pc) in a slot", changed(leaf, {0x0E: words("D102")}), *codes, at=0x0E),
    ]


def _wrong_target() -> list[Outcome]:
    leaf, loop, pair = fx.shc_leaf(), fx.gnu_loop(), fx.coff_pair()
    return [
        judged("SYSROF symbol", _retargeted(leaf, 0x14, "gb", 0), RELOC, at=0x14),
        judged("SYSROF addend", _retargeted(leaf, 0x14, "ga", 4), RELOC, at=0x14),
        judged("ELF symbol", _retargeted(loop, 0x24, "other", 0), RELOC, at=0x24),
        judged("ELF addend", _retargeted(loop, 0x24, "work", 4), RELOC, at=0x24),
        judged("COFF symbol", _retargeted(pair, 0x1C, "h", 0), RELOC, at=0x1C),
        judged("COFF addend", _retargeted(pair, 0x1C, "g_first", 4), RELOC, at=0x1C),
        judged("unknown symbol", _retargeted(leaf, 0x14, "nowhere", 0), RELOC, at=0x14),
    ]


def _shifted_base() -> list[Outcome]:
    found = []
    for name, fixture, slots in (
        ("SYSROF", fx.shc_leaf(), {DATA: 0x1C, BSS: 0x20}),
        ("ELF", fx.gnu_loop(), {DATA: 0x2C, BSS: 0x28}),
    ):
        for section, slot in slots.items():
            places = {**fixture.tu.places, section: fixture.tu.places[section] + 4}
            report = fixture.verify(tu=replace(fixture.tu, places=places))
            codes = (RELOC, LAYOUT) if section == DATA else (RELOC,)
            found.append(judged(f"{name} {section}", report, *codes, at=slot))
    return found


def _wrong_entry() -> list[Outcome]:
    switch = fx.shc_switch()
    cases = list(switch.content.cases)
    cases[2] = cases[2]._replace(target=cases[2].target + 2)
    found = [judged("in the relocation", with_content(switch, cases=tuple(cases)), JUMPTABLE, at=0x1C)]
    plain = replace(switch.content, code=switch.retail, cases=())  # as SHC 5 writes it
    solid = replace(switch, content=plain)
    if not solid.verify().verified:
        found.append(Outcome("the table as constants", (), ("the unchanged file is refused",)))
    report = changed(solid, {0x22: words("0022")})
    return [*found, judged("in the bytes", report, JUMPTABLE, at=0x22)]


def _wrong_endian() -> list[Outcome]:
    loop, switch, leaf = fx.gnu_loop(), fx.shc_switch(), fx.shc_leaf()
    turned = replace(loop.content, code=swap_halfwords(loop.content.code))
    little = parse_elf_object(fx.write_elf(turned, "<"))
    plain = replace(switch, content=Content(switch.retail, {"choose": 0}))
    leaf_code = swap_halfwords(leaf.content.code)
    return [
        judged("little-endian ELF", loop.verify(little), ENDIAN),
        judged("swapped halfwords", with_content(plain, code=swap_halfwords(switch.retail)), ENDIAN, at=0),
        judged("swapped, with relocations", with_content(leaf, code=leaf_code), ENDIAN, at=0),
    ]


def _shared_pool() -> list[Outcome]:
    pair = fx.coff_pair()
    both = changed(pair, {fx.SHARED_AT: words("13572469")})
    first = verify_with_standins(
        fx.coff_first_alone(0x13572469), pair.image, pair.tu, pair.symbols, ["fn_1"]
    )
    return [
        judged("in the whole file", both, POOL32, at=fx.SHARED_AT, users=("fn_1", "fn_2")),
        judged("with fn_1 alone", first, POOL32, at=fx.SHARED_AT, users=("fn_1",)),
    ]


def _extra_function() -> list[Outcome]:
    pair, leaf, loop = fx.coff_pair(), fx.shc_leaf(), fx.gnu_loop()
    extra, found = words("000B E001"), []  # rts; mov #1,r0
    for variant, fixture, name in (
        ("COFF, with a name", pair, "helper"), ("ELF, with a name", loop, "helper"),
        ("SYSROF static, without one", leaf, ""),
    ):  # fmt: skip
        content = fixture.content
        size = len(content.code)
        functions = {**content.functions, **({name: size} if name else {})}
        marks = (*content.marks, *([(size, "CODE")] if content.marks else []))
        changed = replace(content, code=content.code + extra, functions=functions, marks=marks)
        unit = replace(fixture, content=changed).unit
        found.append(judged(variant, fixture.verify(unit), UNMAPPED, SIZE, at=size))
        codes = {finding.code for finding in lint_object(unit, fixture.tu)}
        found.append(linted(f"{variant}, by the linter", codes, UNMAPPED))
    return found


def _wrong_padding() -> list[Outcome]:
    pair, at = fx.coff_pair(), fx.PADDING_AT
    nop = replace(pair, retail=patched(pair.retail, {at: words("0009")}))
    hole = replace(
        pair, write=fx.write_sysrof, read=parse_sysrof_object,
        content=replace(pair.content, holes=((at, at + 2),), marks=()),
    )  # fmt: skip
    return [
        judged("nop for zero", changed(pair, {at: words("0009")}), PADDING, at=at),
        judged("zero for nop", nop.verify(), PADDING, at=at),
        judged("a gap that SHC's linker fills", hole.verify(), PADDING, at=at),
    ]


# Faults in the C

_INTRINSICS = (
    b"static __inline__ int get_sr(void)\n{\n  int r;\n"
    b'  __asm__ volatile ("stc sr,%0" : "=r" (r));\n  return r;\n}\n'
)


def _duplicate_type() -> list[Outcome]:
    return [
        linted("struct in two headers", lint({"b.h": ACTOR}), DUPLICATE_TYPE),
        linted("enum in two headers", lint({"b.h": STATE}), DUPLICATE_TYPE),
        linted("struct in the source", lint({}, SOURCE + ACTOR), DUPLICATE_TYPE),
        linted("another typedef", lint({"b.h": b"typedef int Actor;\n"}), DUPLICATE_TYPE),
    ]


def _inline_asm() -> list[Outcome]:
    found = [
        linted(text, lint({}, SOURCE + text.encode()), INLINE_ASM)
        for text in (
            'void f(void) { __asm("nop"); }', 'void f(void) { asm("nop"); }',
            'void f(void) { a\\\nsm("nop"); }', "#pragma asm\n nop\n#pragma endasm\n",
            "#pragma inline_asm(f)\n", ".word 0x0009\n", ".byte 0, 9\n",
        )
    ]  # fmt: skip
    changed = _INTRINSICS.replace(b"stc sr,%0", b"stc sr,%0\\n\\tnop")
    name = INTRINSICS_HEADER
    return [
        *found,
        linted("changed header", lint({name: changed}, pin=_INTRINSICS), INTRINSIC_HASH),
        linted("two instructions, pinned", lint({name: changed}, pin=changed), INLINE_ASM),
        linted("header without a pin", lint({name: _INTRINSICS}), INLINE_ASM),
    ]


FAULTS: dict[str, Callable[[], list[Outcome]]] = {
    "mutated_sh2_opcode": _mutated_opcode,
    "wrong_pool_const32": _wrong_const32,
    "wrong_pool_const16": _wrong_const16,
    "swapped_delay_slot": _swapped_slot,
    "wrong_reloc_target_or_addend": _wrong_target,
    "shifted_data_bss_base": _shifted_base,
    "wrong_jump_table_entry": _wrong_entry,
    "endianness_mismatch": _wrong_endian,
    "shared_pool_tamper": _shared_pool,
    "duplicate_type_header": _duplicate_type,
    "unmapped_extra_function": _extra_function,
    "bogus_inline_asm": _inline_asm,
    "padding_kind_mismatch": _wrong_padding,
    **REVIEW_FAULTS,
    **GATE_FAULTS,
    **CONFIRM_FAULTS,
    **RECHECK_FAULTS,
    **CLOSING_FAULTS,
}


# What must be accepted


def _errors(fixture: Fixture) -> list[str]:
    report = fixture.verify()
    found = [str(issue) for issue in report.issues]
    found += [f"{finding.code}: {finding.text}" for finding in lint_object(fixture.unit, fixture.tu)]
    found += sorted(lint({}) | lint({INTRINSICS_HEADER: _INTRINSICS}, pin=_INTRINSICS))
    return found if found or report.is_whole_file else ["the file is not verified"]


def _pair_errors() -> list[str]:
    pair = fx.coff_pair()
    report = verify_with_standins(fx.coff_first_alone(), pair.image, pair.tu, pair.symbols, ["fn_1"])
    found = [f"with a stand-in: {issue}" for issue in report.issues]
    if not report.function_verified("fn_1") or report.function_verified("fn_2"):
        found.append("with a stand-in: not exactly fn_1 is verified")
    if report.is_whole_file or report.standins != ("fn_2",):
        found.append("the stand-in is not told apart from compiled code")
    return _errors(pair) + found


CONTROLS: dict[str, Callable[[], list[str]]] = {
    "shc_sysrof_leaf_pool": lambda: _errors(fx.shc_leaf()),
    "shc_sysrof_macsave_switch": lambda: _errors(fx.shc_switch()),
    "gnu_elf32_sh_loop": lambda: _errors(fx.gnu_loop()),
    "sh_coff_shared_pool_standin": _pair_errors,
    **REVIEW_CONTROLS,
    **GATE_CONTROLS,
    **CONFIRM_CONTROLS,
    **RECHECK_CONTROLS,
    **CLOSING_CONTROLS,
}


def run_sh_plants() -> ShPlantResult:
    return run_plants(FAULTS, CONTROLS)


def run_plants(
    plants: Mapping[str, Callable[[], list[Outcome]]], correct: Mapping[str, Callable[[], list[str]]]
) -> ShPlantResult:
    faults, controls = {}, {}
    for name, plant in plants.items():
        try:
            faults[name] = tuple(plant())
        except (FormatError, ValueError) as error:  # refused, but not in the way that it should be
            faults[name] = (Outcome("all", (), (f"{type(error).__name__}: {error}",)),)
    for name, control in correct.items():
        try:
            controls[name] = tuple(control())
        except (FormatError, ValueError) as error:
            controls[name] = (f"{type(error).__name__}: {error}",)
    report = judge_plants(
        {name: not (found and all(o.refused for o in found)) for name, found in faults.items()},
        {name: not errors for name, errors in controls.items()},
    )
    return ShPlantResult(report, faults, controls)
