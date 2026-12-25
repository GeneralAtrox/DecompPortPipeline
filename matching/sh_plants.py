"""Faults in compiled SuperH files and in their C, each of which must be refused with its own error.

A fault counts as refused only if every variant of it gives the expected errors where they belong.
Four correct files must be accepted, or a checker that refuses everything would pass.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from typing import Callable, Iterable, Mapping

from formats import FormatError
from formats.elf import parse_elf_object
from formats.sysrof import parse_sysrof_object
from matching import sh_fixtures as fx
from matching.sh_fixtures import BSS, DATA, TEXT_VA, Content, Fixture, Reloc, patched, words
from matching.sh_standin import verify_with_standins
from matching.sh_verify import (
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
from projects.sh2_lint import (
    DUPLICATE_TYPE,
    INLINE_ASM,
    INTRINSIC_HASH,
    INTRINSICS_HEADER,
    lint_object,
    lint_sources,
)
from symbols.plant_report import PlantReport, judge_plants


@dataclass(frozen=True)
class Outcome:
    """One variant of a fault. `missing` names what was expected and did not come."""

    variant: str
    codes: tuple[str, ...]
    missing: tuple[str, ...] = ()

    @property
    def refused(self) -> bool:
        return bool(self.codes) and not self.missing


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


def _judged(
    variant: str, report: ShReport, *codes: str, at: int | None = None, users: Iterable[str] = ()
) -> Outcome:
    """`at` is the offset where the first of `codes` must be, `users` who must be named there."""
    missing = [code for code in codes if code not in report.codes]
    if at is not None:
        there = [i for i in report.issues if i.code == codes[0] and i.va == TEXT_VA + at]
        if not there:
            missing.append(f"{codes[0]} at {TEXT_VA + at:#x}")
        named = {name for issue in there for name in issue.functions}
        missing += [f"{codes[0]} for {name}" for name in users if name not in named]
        missing += [f"{name} is still verified" for name in users if report.function_verified(name)]
    if report.verified:
        missing.append("the file is still verified")
    return Outcome(variant, tuple(sorted(report.codes)), tuple(missing))


def _changed(fixture: Fixture, changes: Mapping[int, bytes]) -> ShReport:
    """The verdict on the object with other bytes at some offsets of its code."""
    content = replace(fixture.content, code=patched(fixture.content.code, changes))
    return replace(fixture, content=content).verify()


def _with(fixture: Fixture, **changes: object) -> ShReport:
    return replace(fixture, content=replace(fixture.content, **changes)).verify()


def _retargeted(fixture: Fixture, offset: int, name: str, addend: int) -> ShReport:
    relocs = tuple(
        Reloc(offset, name, addend) if reloc.offset == offset else reloc
        for reloc in fixture.content.relocs
    )
    return _with(fixture, relocs=relocs)


# Faults in the compiled file


def _mutated_opcode() -> list[Outcome]:
    switch, leaf = fx.shc_switch(), fx.shc_leaf()
    return [
        _judged("cmp/hi for cmp/hs", _changed(switch, {6: words("3412")}), OPCODE, at=6),
        _judged("another register", _changed(leaf, {0x0E: words("2132")}), OPCODE, at=0x0E),
        _judged("one more to add", _changed(fx.gnu_loop(), {0x12: words("70FE")}), OPCODE, at=0x12),
    ]


def _wrong_const32() -> list[Outcome]:
    return [_judged("plus one", _changed(fx.shc_leaf(), {0x18: words("00012346")}), POOL32, at=0x18)]


def _wrong_const16() -> list[Outcome]:
    leaf = fx.shc_leaf()
    # A reader that rounds a `mov.w` down to four bytes takes the constant at 0x10 for that at 0x12.
    rounded = _changed(leaf, {0x12: leaf.content.code[0x10:0x12]})
    return [
        _judged("plus one", _changed(leaf, {0x12: words("012D")}), POOL16, at=0x12),
        _judged("rounded to four bytes", rounded, POOL16, at=0x12),
    ]


def _swapped_slot() -> list[Outcome]:
    leaf, loop = fx.shc_leaf(), fx.gnu_loop()
    codes = (OPCODE, ILLEGAL_SLOT)
    return [
        _judged("rts and its slot", _changed(leaf, {0x0C: words("2122 000B")}), OPCODE, at=0x0C),
        _judged("bf/s and its slot", _changed(loop, {0x16: words("2102 8FF6")}), *codes, at=0x16),
        _judged("mov.l @(d,pc) in a slot", _changed(leaf, {0x0E: words("D102")}), *codes, at=0x0E),
    ]


def _wrong_target() -> list[Outcome]:
    leaf, loop, pair = fx.shc_leaf(), fx.gnu_loop(), fx.coff_pair()
    return [
        _judged("SYSROF symbol", _retargeted(leaf, 0x14, "gb", 0), RELOC, at=0x14),
        _judged("SYSROF addend", _retargeted(leaf, 0x14, "ga", 4), RELOC, at=0x14),
        _judged("ELF symbol", _retargeted(loop, 0x24, "other", 0), RELOC, at=0x24),
        _judged("ELF addend", _retargeted(loop, 0x24, "work", 4), RELOC, at=0x24),
        _judged("COFF symbol", _retargeted(pair, 0x1C, "h", 0), RELOC, at=0x1C),
        _judged("COFF addend", _retargeted(pair, 0x1C, "g_first", 4), RELOC, at=0x1C),
        _judged("unknown symbol", _retargeted(leaf, 0x14, "nowhere", 0), RELOC, at=0x14),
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
            found.append(_judged(f"{name} {section}", report, *codes, at=slot))
    return found


def _wrong_entry() -> list[Outcome]:
    switch = fx.shc_switch()
    cases = list(switch.content.cases)
    cases[2] = cases[2]._replace(target=cases[2].target + 2)
    found = [_judged("in the relocation", _with(switch, cases=tuple(cases)), JUMPTABLE, at=0x1C)]
    plain = replace(switch.content, code=switch.retail, cases=())  # as SHC 5 writes it
    solid = replace(switch, content=plain)
    if not solid.verify().verified:
        found.append(Outcome("the table as constants", (), ("the unchanged file is refused",)))
    report = _changed(solid, {0x22: words("0022")})
    return [*found, _judged("in the bytes", report, JUMPTABLE, at=0x22)]


def _wrong_endian() -> list[Outcome]:
    loop, switch, leaf = fx.gnu_loop(), fx.shc_switch(), fx.shc_leaf()
    turned = replace(loop.content, code=swap_halfwords(loop.content.code))
    little = parse_elf_object(fx.write_elf(turned, "<"))
    plain = replace(switch, content=Content(switch.retail, {"choose": 0}))
    leaf_code = swap_halfwords(leaf.content.code)
    return [
        _judged("little-endian ELF", loop.verify(little), ENDIAN),
        _judged("swapped halfwords", _with(plain, code=swap_halfwords(switch.retail)), ENDIAN, at=0),
        _judged("swapped, with relocations", _with(leaf, code=leaf_code), ENDIAN, at=0),
    ]


def _shared_pool() -> list[Outcome]:
    pair = fx.coff_pair()
    both = _changed(pair, {fx.SHARED_AT: words("13572469")})
    first = verify_with_standins(
        fx.coff_first_alone(0x13572469), pair.image, pair.tu, pair.symbols, ["fn_1"]
    )
    return [
        _judged("in the whole file", both, POOL32, at=fx.SHARED_AT, users=("fn_1", "fn_2")),
        _judged("with fn_1 alone", first, POOL32, at=fx.SHARED_AT, users=("fn_1",)),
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
        found.append(_judged(variant, fixture.verify(unit), UNMAPPED, SIZE, at=size))
        codes = {finding.code for finding in lint_object(unit, fixture.tu)}
        found.append(_linted(f"{variant}, by the linter", codes, UNMAPPED))
    return found


def _wrong_padding() -> list[Outcome]:
    pair, at = fx.coff_pair(), fx.PADDING_AT
    nop = replace(pair, retail=patched(pair.retail, {at: words("0009")}))
    hole = replace(
        pair, write=fx.write_sysrof, read=parse_sysrof_object,
        content=replace(pair.content, holes=((at, at + 2),), marks=()),
    )  # fmt: skip
    return [
        _judged("nop for zero", _changed(pair, {at: words("0009")}), PADDING, at=at),
        _judged("zero for nop", nop.verify(), PADDING, at=at),
        _judged("a gap that SHC's linker fills", hole.verify(), PADDING, at=at),
    ]


# Faults in the C

_ACTOR = b"typedef struct Actor { int x; int y; } Actor;\n"
_STATE = b"enum State { OFF, ON };\n"
_SOURCE = b'#include "game.h"\nint leaf(Actor *a)\n{\n  return a->x;\n}\n'
_INTRINSICS = (
    b"static __inline__ int get_sr(void)\n{\n  int r;\n"
    b'  __asm__ volatile ("stc sr,%0" : "=r" (r));\n  return r;\n}\n'
)


def _lint(headers: dict[str, bytes], source: bytes = _SOURCE, pin: bytes | None = None) -> set[str]:
    headers = {"game.h": _ACTOR + _STATE, **headers}
    pins = {} if pin is None else {INTRINSICS_HEADER: hashlib.sha256(pin).hexdigest()}
    return {finding.code for finding in lint_sources(headers, {"src/tu.c": source}, pins)}


def _linted(variant: str, codes: set[str], *wanted: str) -> Outcome:
    return Outcome(variant, tuple(sorted(codes)), tuple(code for code in wanted if code not in codes))


def _duplicate_type() -> list[Outcome]:
    return [
        _linted("struct in two headers", _lint({"b.h": _ACTOR}), DUPLICATE_TYPE),
        _linted("enum in two headers", _lint({"b.h": _STATE}), DUPLICATE_TYPE),
        _linted("struct in the source", _lint({}, _SOURCE + _ACTOR), DUPLICATE_TYPE),
        _linted("another typedef", _lint({"b.h": b"typedef int Actor;\n"}), DUPLICATE_TYPE),
    ]


def _inline_asm() -> list[Outcome]:
    found = [
        _linted(text, _lint({}, _SOURCE + text.encode()), INLINE_ASM)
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
        _linted("changed header", _lint({name: changed}, pin=_INTRINSICS), INTRINSIC_HASH),
        _linted("two instructions, pinned", _lint({name: changed}, pin=changed), INLINE_ASM),
        _linted("header without a pin", _lint({name: _INTRINSICS}), INLINE_ASM),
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
}


# What must be accepted


def _errors(fixture: Fixture) -> list[str]:
    report = fixture.verify()
    found = [str(issue) for issue in report.issues]
    found += [f"{finding.code}: {finding.text}" for finding in lint_object(fixture.unit, fixture.tu)]
    found += sorted(_lint({}) | _lint({INTRINSICS_HEADER: _INTRINSICS}, pin=_INTRINSICS))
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
}


def run_sh_plants() -> ShPlantResult:
    faults, controls = {}, {}
    for name, plant in FAULTS.items():
        try:
            faults[name] = tuple(plant())
        except (FormatError, ValueError) as error:  # refused, but not in the way that it should be
            faults[name] = (Outcome("all", (), (f"{type(error).__name__}: {error}",)),)
    for name, control in CONTROLS.items():
        try:
            controls[name] = tuple(control())
        except (FormatError, ValueError) as error:
            controls[name] = (f"{type(error).__name__}: {error}",)
    report = judge_plants(
        {name: not (found and all(o.refused for o in found)) for name, found in faults.items()},
        {name: not errors for name, errors in controls.items()},
    )
    return ShPlantResult(report, faults, controls)
