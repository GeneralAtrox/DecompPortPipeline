"""Faults that the cold synthesizer, its header and its score have to refuse, with sound controls.

Five kinds: a program that differs from the expected one in one thing, a vtable with a pointer that
is no function, a header that puts something elsewhere, a wrong claim put before the score, and the
wrong answers of earlier versions (`cold_shape_plants`, `cold_call_plants`, `cold_slot_plants`,
`cold_object_plants`, `cold_entry_plants`, `cold_local_plants`, `cold_branch_plants`, `cold_check_plants`,
`cold_batch_plants`, `cold_reuse_plants`). The programs are built by Visual C++ 6 and only read; without
that compiler the suite is not run.
"""
from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from core.onboard.prepare_types import Types
from core.stamp import short_temp_dir
from symbols.cold.batch_plants import plant_batches
from symbols.cold.branch_plants import plant_branches
from symbols.cold.call_plants import plant_calls
from symbols.cold.check_plants import plant_checks
from symbols.cold.emit import compile_header, emit_checks, emit_cold_header, identifiers
from symbols.cold.entry_plants import plant_entries
from symbols.cold.eval import score_program
from symbols.cold.fixtures import (
    CLASSES, COMPILER, SIGNATURES, VARIANTS, Probe, ProbeFailed, build_probe, has_tools, with_word,
)  # fmt: skip
from symbols.cold.local_plants import plant_locals
from symbols.cold.model import ColdClass, ColdProgram
from symbols.cold.object_plants import plant_objects
from symbols.cold.reuse_plants import plant_reuses
from symbols.cold.shape_plants import plant_shapes
from symbols.cold.slot_plants import plant_slots
from symbols.cold.types import recover_cold_program
from symbols.plant_report import PlantReport, judge_plants

_JOBS = 4
_KINDS = {True: "RTTI", False: "/GR-"}
# What has to be 100% for a program that is recovered without a fault.
_FLAWLESS = (
    "vtable address precision", "vtable address recall", "vtable slot precision",
    "inheritance, direct base", "inheritance recall", "sizeof exact, all", "field offset precision",
    "field recall", "field type accuracy", "calling convention", "stack argument bytes",
    "return category",
)  # fmt: skip


def differences(program: ColdProgram, probe: Probe) -> list[str]:
    """Where a recovered program is not what the plain source says."""
    found = []
    by_table = {one.tables[0].va: one for one in program.classes if one.tables}
    for name, expected in CLASSES.items():
        one = by_table.get(probe.names[f"?_7{name}"])
        if one is None:
            found.append(f"{name}: not found")
            continue
        base = by_table.get(probe.names.get(f"?_7{expected.base}", 0))
        facts = {
            "size": (one.size, expected.size),
            "bases": (one.bases, ((base.name, 0),) if base else ()),
            "slots": (len(one.slots), expected.slots),
            "fields": ({field.offset: field.type_name for field in one.fields}, expected.fields),
        }
        found += [f"{name} {what}: {got}" for what, (got, wanted) in facts.items() if got != wanted]
        if not set(one.slots) <= probe.truth.functions:
            found.append(f"{name}: a slot is no function")
    if by_table and by_table.get(probe.names["?_7Tank"], ColdClass("")).size_source != "alloc":
        found.append("Tank: its size is not the one that `new` gets")
    for name, wanted in SIGNATURES.items():
        one = program.signatures.get(probe.names[name])
        got = (one.convention, one.stack_bytes, one.returns) if one else None
        if got != wanted:
            found.append(f"{name}: {got}")
    return found


def is_flawless(program: ColdProgram, probe: Probe, has_unused: bool = False) -> bool:
    """What the score says: every measure has something to count and all of it is right. Members
    that no code uses cannot be found, so a program that has some is short of them."""
    scores = score_program(program, probe.truth)
    return all(
        scores[name].total and scores[name].share == 1
        for name in _FLAWLESS if not (has_unused and name == "field recall")
    )  # fmt: skip


def _tank(program: ColdProgram, probe: Probe) -> ColdClass:
    return next(one for one in program.classes
                if one.tables and one.tables[0].va == probe.names["?_7Tank"])  # fmt: skip


# --- wrong claims ---------------------------------------------------------------------------------


def _with_class(program: ColdProgram, old: ColdClass, **changes: object) -> ColdProgram:
    classes = tuple(replace(one, **changes) if one is old else one for one in program.classes)
    return replace(program, classes=classes)


def _with_field(program: ColdProgram, old: ColdClass, at: int, **changes: object) -> ColdProgram:
    fields = tuple(replace(one, **changes) if one.offset == at else one for one in old.fields)
    return _with_class(program, old, fields=fields)


def _with_signature(program: ColdProgram, va: int, **changes: object) -> ColdProgram:
    changed = replace(program.signatures[va], **changes)
    return replace(program, signatures={**program.signatures, va: changed})


def _claims(program: ColdProgram, probe: Probe) -> dict[str, ColdProgram]:
    tank, add = _tank(program, probe), probe.names["AddThree"]
    table = tank.tables[0]
    bad_slot = replace(table, slots=(probe.names["arena"], *table.slots[1:]))
    return {
        "field one byte off": _with_field(program, tank, 0x1C, offset=0x1D),
        "integer called a float": _with_field(program, tank, 0x1C, type_name="float"),
        "double called a float": _with_field(program, tank, 0x10, type_name="float", size=4),
        "field left out": _with_class(program, tank, fields=tank.fields[:-1]),
        "size too small": _with_class(program, tank, size=tank.size - 4),
        "base at another offset": _with_class(program, tank, bases=((tank.bases[0][0], 4),)),
        "base left out": _with_class(program, tank, bases=()),
        "vtable at another address": _with_class(program, tank, tables=(replace(table, va=table.va + 4),)),
        "vtable slot in the data": _with_class(program, tank, tables=(bad_slot,)),
        "wrong calling convention": _with_signature(program, add, convention="__cdecl"),
        "wrong argument count": _with_signature(program, add, stack_bytes=8),
        "wrong result": _with_signature(program, add, returns="void"),
    }  # fmt: skip


# --- broken headers -------------------------------------------------------------------------------


def _edit(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise ProbeFailed(f"the header has {old!r} {text.count(old)} times")
    return text.replace(old, new)


def _headers(header: str, checks: str, tank: str) -> dict[str, tuple[str, str]]:
    """Broken in one place each, with the checks that go with them."""
    field = "    uint32_t field_1C; /* 0x1C */\n"
    own = header.index(f"struct {tank} ")
    without_base = header[:own] + header[own:].replace(" : public ", " { //", 1)
    return {
        "gap too long": (_edit(header, "_pad_0C[0x4]", "_pad_0C[0x8]"), checks),
        "field too narrow": (_edit(header, "uint32_t field_1C", "uint16_t field_1C"), checks),
        "field missing": (_edit(header, field, ""), checks),
        "base missing": (without_base, checks),
        "end too short": (_edit(header, "_pad_24[0x4]", "_pad_24[0x1]"), checks),
        "virtual functions missing": (header.replace("    virtual ", "    // virtual "), checks),
        "check for another offset": (header, _edit(checks, "field_1C) == 0x1C", "field_1C) == 0x20")),
        "check for another size": (header, _edit(checks, f"sizeof({tank}) == 0x28", f"sizeof({tank}) == 0x24")),
    }  # fmt: skip


def _is_read_by_prepare(folder: Path, name: str) -> bool:
    """`dp.py prepare` finds the class in the header, with its fields and its base's."""
    text = "\n".join(Types([folder], {}).of(f"{name}::Tick"))
    return all(field in text for field in ("double field_10;", "uint16_t field_1A;", "float field_04;"))


# --- the suite ------------------------------------------------------------------------------------


def _bad_pointers(probe: Probe) -> dict[str, int]:
    return {
        "the data": probe.names["arena"],
        "no section": 0x00000010,
        "the middle of an instruction": probe.names["Blend"] + 1,
    }


def _plant_tables(folder: Path, kind: str, probe: Probe) -> dict[str, bool]:
    """A slot that is no function ends its table; the table is no class if that is the first one."""
    table, faults = probe.names["?_7Tank"], {}
    for number, (place, value) in enumerate(_bad_pointers(probe).items()):
        for slot in (0, 1):
            image = with_word(probe, folder / f"{kind[-3:]}{number}{slot}.exe", table + 4 * slot, value)
            program = recover_cold_program(image)
            claimed = {va for one in program.classes for t in one.tables for va in t.slots}
            faults[f"{kind}: slot {slot} points to {place}"] = (
                value in claimed or not differences(program, probe)
            )
    return faults


def _plant_headers(folder: Path, kind: str, program: ColdProgram, probe: Probe) -> tuple[dict, dict]:
    header = emit_cold_header(program.classes, program.signatures)
    checks = emit_checks(program.classes)
    name = identifiers(program.classes)[_tank(program, probe).name]

    def compiles(number: int, texts: tuple[str, str]) -> bool:
        place = folder / f"header_{kind[-3:]}_{number}"
        place.mkdir()
        return compile_header(COMPILER, *texts, place)[0] == 0

    faults = {
        f"{kind} header: {what}": compiles(number, texts)
        for number, (what, texts) in enumerate(_headers(header, checks, name).items(), 1)
    }
    controls = {f"{kind} header compiles with every check": compiles(0, (header, checks))}
    read = _is_read_by_prepare(folder / f"header_{kind[-3:]}_0", name)
    return faults, controls | {f"{kind} header is read by prepare": read}


def _run_kind(folder: Path, with_rtti: bool, build: Callable[..., Probe]) -> tuple[dict, dict]:
    kind = _KINDS[with_rtti]
    probe = build(folder, with_rtti)
    program = recover_cold_program(probe.image)
    controls = {
        f"{kind} program is as its source": not differences(program, probe),
        f"{kind} program has a full score": is_flawless(program, probe),
    }
    faults = {f"{kind} score: {name}": is_flawless(claim, probe)
              for name, claim in _claims(program, probe).items()}  # fmt: skip
    for mark, (what, sign) in VARIANTS.items():
        other = build(folder, with_rtti, mark)
        got = recover_cold_program(other.image)
        faults[f"{kind} program with another {what}"] = not any(
            found.startswith(sign) for found in differences(got, other)
        )
        controls[f"{kind} program with another {what} has a full score"] = is_flawless(got, other, True)
    linked = build(folder, with_rtti, incremental=True)
    controls[f"{kind} program of an incremental link"] = not differences(
        recover_cold_program(linked.image), linked
    )
    faults |= _plant_tables(folder, kind, probe)
    more_faults, more_controls = _plant_headers(folder, kind, program, probe)
    return faults | more_faults, controls | more_controls


def run_cold_plants() -> PlantReport | None:
    """Every fault has to be refused, every control accepted. None where Visual C++ 6.5 and its
    linker are not on this machine."""
    if not has_tools():
        return None
    faults: dict[str, bool] = {}
    controls: dict[str, bool] = {}
    try:
        with short_temp_dir("cold plants") as folder, ThreadPoolExecutor(_JOBS) as pool:
            runs = [pool.submit(_run_kind, folder, with_rtti, build_probe) for with_rtti in _KINDS]
            runs += [pool.submit(plant, folder) for plant in (
                plant_shapes, plant_calls, plant_slots, plant_objects, plant_entries, plant_locals,
                plant_branches, plant_checks, plant_batches, plant_reuses,
            )]  # fmt: skip
            for run in runs:
                some_faults, some_controls = run.result()
                faults |= some_faults
                controls |= some_controls
    except ProbeFailed as error:
        controls[f"the probes can be built: {error}"] = False
    return judge_plants(faults, controls)
