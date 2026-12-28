"""The MC68000 judge: its planted faults, its lint, the manifest, and `dp.py m68k-verify`."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace

import pytest

import dp
from core.codec import SchemaError
from matching.m68k import harness as m68k_harness
from matching.m68k.msvc import installed_toolset
from matching.m68k.plant_code import BASE, CAMERA, LEAVES
from matching.m68k.plant_controls import CONTROLS, SPRITES, VBLANK, WAVE
from matching.m68k.plant_escapes import ESCAPES
from matching.m68k.plants import FAULTS, run_planted_self_test
from matching.m68k.spec import parse_spec
from matching.m68k.vectors import start_of, synthesize_m68k_vectors
from matching.m68k.verify import judge_compiled, spec_problems, verify_m68k_routine
from matching.multi_ver import CompilerUnavailable
from modes.mode_a.lint_text import words_of
from projects.m68k.lint import lint_m68k_source
from projects.m68k.manifest import check_manifest
from projects.m68k.tables import lists
from projects.m68k.words import types_of


@pytest.fixture(scope="module")
def compiler():
    try:
        return installed_toolset()
    except CompilerUnavailable as error:
        pytest.skip(str(error))


@pytest.fixture(scope="module")
def planted(compiler):
    return run_planted_self_test(compiler)


def bans(routine, source: str) -> str:
    return "\n".join(str(one) for one in lint_m68k_source(source, routine.spec).bans)


# --- the planted faults


@pytest.mark.plant
@pytest.mark.parametrize("name", FAULTS)
def test_each_fault_is_refused_for_its_own_reason(planted, name):
    assert [(one.variant.name, one.problem) for one in planted.faults[name] if one.problem] == []


@pytest.mark.parametrize("name", CONTROLS)
def test_each_correct_routine_is_accepted(planted, name):
    found = planted.controls[name]
    assert found.accepted, found.texts
    for one in found.entries:
        assert one.report.blocks_hit == one.report.blocks_total
        assert len(one.report.mutants) == 16 and "survived" not in dict(one.report.mutants).values()


@pytest.mark.parametrize("routine", LEAVES, ids=lambda one: one.name)
def test_the_other_routines_of_the_faults_are_right_as_they_are(compiler, routine):
    found = verify_m68k_routine(routine.rom, routine.spec, routine.source, tools=compiler)
    assert found.accepted, found.texts


@pytest.mark.plant
def test_the_plants_are_forty_and_twenty_one(planted):
    report = planted.report
    assert (report.planted, report.rejected, report.controls) == (40, 40, 21)
    assert report.refused_controls == () and planted.as_json()["passed"] is True


@pytest.mark.plant
def test_a_worker_is_not_told_of_hidden_vectors(planted):
    overfit = next(one for one in planted.faults["G14_undeclared_input_or_overfit"] if "dev" in one.variant.name)
    found = verify_m68k_routine(CAMERA.rom, CAMERA.spec, overfit.variant.source)
    shown = json.dumps(found.as_json())
    assert not found.accepted and "hidden" not in shown and found.as_json()["entries"][0]["dev_failing"] == []


@pytest.mark.plant
@pytest.mark.parametrize(
    ("line", "text"),
    [
        ("while (m68k.d[0] < 0xFFFFFFFFu) m68k.d[1] ^= 1u;", "no end"),
        ("while (gen_load(0xFFFF0000u, 1) < 0x100u) ++sum;", "no end"),
        ("m68k.d[sum * 100000u] = 1u;", "crashed with exception 0xc0000005"),
        ("sum /= gen_load(0xFFFF0000u, 1) >> 8;", "crashed with exception 0xc0000094"),
        ("(void)gen_load(0xA10001u, 1);", "is a device"),
        ("gen_store(0x400u, 2, sum);", "write to read-only ROM"),
        ("gen_native_charge(4000u);", "cycles is"),
    ],
)
def test_a_candidate_that_hangs_or_crashes_is_only_wrong(compiler, line, text):
    """Each runs in the harness's own process, and none may take the judge with it."""
    store = "    set_word(&m68k.d[0], sum);\n"
    source = CAMERA.source.replace(store, f"    {line}\n{store}")
    spec = replace(CAMERA.spec, cycles_fixed=None, cycles_min=52, cycles_max=60) if "charge" in line else CAMERA.spec
    found = verify_m68k_routine(CAMERA.rom, spec, source, tools=compiler)
    assert not found.accepted and text in "\n".join(found.texts), found.texts


# --- one build, and the audit between its compiler and its linker


@pytest.fixture
def started(monkeypatch):
    """The tools and programs that the harness starts, in order."""
    names = []
    for name in ("run_compiler", "run_linker"):
        real = getattr(m68k_harness, name)
        monkeypatch.setattr(m68k_harness, name, lambda *a, _real=real, _name=name: names.append(_name) or _real(*a))
    answer = m68k_harness.Harness._answer
    monkeypatch.setattr(m68k_harness.Harness, "_answer", lambda *a: names.append("run") or answer(*a))
    return names


@pytest.mark.parametrize("routine", [CAMERA, VBLANK], ids=lambda one: one.name)
def test_a_verdict_takes_one_compiler_one_linker_and_one_program(compiler, planted, started, routine):
    found = verify_m68k_routine(routine.rom, routine.spec, routine.source, tools=compiler)
    assert found.accepted and started == ["run_compiler", "run_linker", "run"]


@pytest.mark.plant
@pytest.mark.parametrize("variant", [one for one in ESCAPES["G16_host_call_or_kept_state"] if one.is_compiled_only],
                         ids=lambda one: one.name)  # fmt: skip
def test_what_the_audit_refuses_is_never_linked(compiler, planted, started, variant):
    found = judge_compiled(variant.routine.rom, variant.spec, variant.source, tools=compiler)
    assert not found.accepted and re.search(variant.wanted, "\n".join(found.texts)), found.texts
    assert started == ["run_compiler"]


@pytest.mark.parametrize(
    "line",
    [
        "switch (sum & 7u) { case 0: m68k.d[1] += 0u; break; case 1: sum += gen_load(0u, 1) & 0u; break;"
        " case 2: gen_store(0xFFFF0000u, 1, gen_load(0xFFFF0000u, 1)); break; case 3: sum += 0u; break;"
        " case 4: sum ^= gen_load(4u, 2) & 0u; break; case 5: sum |= gen_load(8u, 2) & 0u; break; default: break; }",
        "{ static const u16 rows[] = {0, 0, 0, 1}; sum += rows[sum & 1u]; }",
        "{ u32 kept[80] = {0}; kept[sum & 63u] = 1u; sum += kept[64u + (sum & 7u)]; }",
        "{ u8 kept[8192]; u32 i; for (i = 0; i < 8192u; ++i) kept[i] = ram[i]; sum += kept[sum & 0x1FFFu] & 0u; }",
        "{ u32 i; for (i = 0; i < 64u; ++i) ram[0x100u + i] = (u8)(ram[0x100u + i] + 0u); }",
    ],
)
def test_what_the_compiler_adds_by_itself_is_no_fault(compiler, line):
    source = CAMERA.source.replace("    set_word(&m68k.d[0], sum);\n", f"    {line}\n    set_word(&m68k.d[0], sum);\n")
    assert bans(CAMERA, source) == ""
    found = "\n".join(verify_m68k_routine(CAMERA.rom, CAMERA.spec, source, tools=compiler).texts)
    assert not re.search("cannot run|no verdict|vectors differ", found), found


# --- vectors


def test_the_vectors_are_the_same_each_time_and_junk_the_unused_halves():
    spec = SPRITES.spec
    vectors = synthesize_m68k_vectors(spec, BASE)
    assert vectors == synthesize_m68k_vectors(spec, BASE)
    assert [one.group for one in vectors] == ["dev"] * 48 + ["hidden"] * 48
    assert len({one.content for one in vectors}) == 96
    for group in ("dev", "hidden"):
        for fill, least in (("zero", 24), ("junk", 48)):
            starts = [start_of(spec, one, fill) for one in vectors if one.group == group]
            for number in (0, 1, 4, 7):
                assert sum(start.registers[number] >> 16 != 0 for start in starts) >= least


# --- the lint


@pytest.mark.plant
@pytest.mark.parametrize(
    ("old", "new", "text"),
    [
        ("    gen_store(m68k.a[6], 2, value);", "    __asm { nop }", "asm"),
        ("    gen_store(m68k.a[6], 2, value);", "    *(u32 *)(ram + 4) = value;", "raw host pointer cast"),
        ("    gen_store(m68k.a[6], 2, value);", "    u16 *there = (u16 *)&ram[4]; *there = 1;", "raw host pointer cast"),
        ("    gen_store(m68k.a[6], 2, value);", "    rom[4] = (u8)value;", "a write to rom"),
        ("    gen_store(m68k.a[6], 2, value);", "    WinExec(0, value);", "WinExec is no function"),
        ("    gen_store(m68k.a[6], 2, value);", "    m68k.cyc += value;", "the kit's own state"),
        ("#include \"gen_native.h\"", "#include \"gen_native.h\"\n%:include <windows.h>", "digraph"),
        ("static void put_cell", "extern void exit(int);\nstatic void put_cell", "extern"),
        ("static void put_cell", "void exit(int);\nstatic void put_cell", "exit is declared"),
        ("static void put_cell", "static u32 kept;\nstatic void put_cell", "a variable outside"),
        ("static void put_cell", "typedef void (*Any)(void);\nstatic void put_cell", "pointer"),
        ("#include \"gen_native.h\"", "#include \"gen_native.h\"\n#include <windows.h>", "windows.h"),
        ("#include \"gen_native.h\"", "#include \"gen_native.h\"\n#pragma comment(lib, \"x\")", "pragma"),
        ("static void put_cell", f"static const u16 heights[] = {{{'7, ' * 16}}};\nstatic void put_cell", "32 bytes"),
        ("put_cell(next_offset() + m68k.d[1]);", "u32 var_4 = next_offset(); put_cell(var_4);", "var_4"),
        ("gen_observe(0x416u);", "gen_observe(0x416u); gen_observe(0x41Au);", "0x41a.* is no observer"),
        ("gen_observe(0x416u);", "gen_device_wr(0xC00004u, 2, 0u); gen_observe(0x416u);", "SpriteCull_DEVICE is not"),
        ("static void put_cell", "typedef void Any;\nstatic void put_cell", "without a type"),
        ("static void put_cell", "static u32 kept[sizeof(const u32)];\nstatic void put_cell", "a variable outside"),
        ("static void put_cell", "const u16 seen[] = {1};\nstatic void put_cell", "make it static"),
        ("static void put_cell", "static u32 f();\nstatic void put_cell", "without its parameters"),
        ("static void put_cell", "/* 0x0 */ #pragma once\nstatic void put_cell", "pragma"),
        ("static void put_cell", "#define A 1 \\ \nstatic u32 kept;\nstatic void put_cell", "blanks behind it"),
        ("static void put_cell", "#define gen_observe(at)\nstatic void put_cell", "a meaning already"),
        ("static void put_cell", "#define F(x) x\nstatic void put_cell", "^$"),
        ("    gen_store(m68k.a[6], 2, value);", "    (exit)(0);", "does not name it"),
        ("    gen_store(m68k.a[6], 2, value);", "    { u32 static kept; kept++; }", "outlives its function"),
        ("    gen_store(m68k.a[6], 2, value);", "    { static const u32 a = 1u, *p; p = &a; }", "outlives its function"),
    ],
)
def test_the_lint_bans(old, new, text):
    assert old in SPRITES.source
    found = bans(SPRITES, SPRITES.source.replace(old, new, 1))
    assert re.search(text, found), found


@pytest.mark.parametrize(
    ("code", "size"),
    [
        ("struct { u8 a; u32 b; } s = {1, 2};", 5), ("struct { u8 pad; u64 data[16]; } s = {0u, {1, 2, 3}};", 25),
        ("struct { u8 a[2]; u32 b; } s[2] = {1, 2, 3, 4, 5, 6};", 12), ("struct { u8 a[N]; u64 b; } s = {1, 2};", 16),
        ("struct { u8 a; u64 b; } s = {.b = 1};", 8), ("struct { u8 a; struct { u16 b, c; } d; } s = {1, .d = {2, 3}};", 5),
        ("struct S { u8 a, *b; }; void f(void) { struct S s = {1, 0}; }", 9), ("u16 a[2][2] = {{1}, {2, 3}};", 6),
        ("typedef struct { u16 a[3]; } T; const T static t[] = {{{1, 2, 3}}, {{4}}};", 8), ("u32 kept[80] = {0};", 4),
        ("u8 a = x ? 1 : 2, b[2] = {1, 2};", 2), ("unsigned long long a[1] = {1};", 8), ("enum { A } a[2] = {A, A};", 8),
        ("M68k s = {{1, 2}, {3}, 4, 5, 6, 7, 8};", 27), ("Other s = {1};", 8), ("struct { u32 a : 3, b : 9; } s = {1, 2};", 3),
        ("u8 f(void) { if (x) { g(); } u8 t[3] = {1, 2, 3}; }", 3), ("x = ((const u16 *[2]){0, 0})[1];", 16),
        ("x = ((struct { u8 a; struct { u64 b, c; } d; }){ 1u, .d = {2u, 3u} }).a;", 17), ("u64 typedef W; W a[2] = {1, 2};", 16),
        ("void f(void) { typedef u8 W; } void g(void) { u64 typedef W; W a[2] = {1, 2}; }", 16),
        ("void f(void) { typedef u8 W; } void g(void) { struct { u64 b[2]; } typedef W; W a = {{1, 2}}; }", 16),
        ("const u32 *t[1] = {(const u32[]){1, 2, 3}};", 20), ("typedef u8 W; struct S { W a[9]; } s = {{1, 2, 3}};", 3),
    ],
)  # fmt: skip
def test_a_value_counts_as_wide_as_where_it_goes(code, size):
    assert sum(found for _, found in lists(code)) == size


@pytest.mark.parametrize(
    ("code", "names"),
    [
        ("typedef struct Tag { u32 a; } Alias;", {"Alias"}), ("u64 typedef Wide, Row[1 ? 2 : 3];", {"Wide", "Row"}),
        ("void f(void) { } struct Tag { u8 a; } typedef Alias;", {"Alias"}), ("typedef enum E { ONE, TWO } const Kind;", {"Kind"}),
    ],
)  # fmt: skip
def test_only_the_names_of_types_are_types(code, names):
    assert types_of(words_of(code)) - types_of([]) == names


def test_the_lint_lets_correct_routines_through():
    for routine in (*CONTROLS.values(), *LEAVES):
        assert bans(routine, routine.source) == "", routine.name
    small = "static const u16 heights[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};\n"
    source = SPRITES.source.replace("static void put_cell", small + "static void put_cell")
    assert bans(SPRITES, source) == ""
    macros = "#define SEEN 0x416u\n#define WIDE(x) ((u32)(s32)(s16)(x))\n#define DROP(x) do { (x) -= 2u; } while (0)\n"
    source = SPRITES.source.replace("static u32 next_offset", macros + "static u32 next_offset")
    source = source.replace("gen_observe(0x416u)", "gen_observe(SEEN)").replace("m68k.a[6] -= 2u", "DROP(m68k.a[6])")
    source = source.replace("m68k.a[6], 2, value", "m68k.a[6], 2, WIDE(value & ram[0]) | (value)")
    assert bans(SPRITES, source) == ""


@pytest.mark.plant
def test_the_lint_holds_charges_and_devices_against_the_spec():
    fixed = replace(WAVE.spec, cycles_fixed=550, cycles_min=None, cycles_max=None)
    found = "\n".join(map(str, lint_m68k_source(WAVE.source, fixed).bans))
    assert "gen_native_charge is used" in found
    silent = VBLANK.source.replace("gen_device_rd", "gen_load").replace("gen_device_wr", "gen_store")
    assert "never used" in bans(VBLANK, silent)


# --- the spec and the manifest


@pytest.mark.plant
@pytest.mark.parametrize(
    ("change", "text"),
    [
        ({"cycles_fixed": 53}, "even number of cycles"), ({"cycles_fixed": 14}, "outside of"),
        ({"cycles_fixed": 127858}, "outside of"), ({"cycles_min": 20}, "either cycles_fixed"),
        ({"span_bytes": 13}, "length"), ({"entries": [BASE + 0x100]}, "outside of the routine"),
        ({"observer_pcs": [0x500]}, "outside of the routine"), ({"symbol": "a b"}, "no name"), ({"color": 1}, "color"),
    ],
)  # fmt: skip
def test_a_spec_that_cannot_be_is_refused(change, text):
    good = {"symbol": "CameraSum", "entries": [BASE], "span_va": BASE, "span_bytes": 14, "cycles_fixed": 52}
    assert parse_spec(good)
    with pytest.raises(SchemaError, match=text):
        parse_spec(good | change)


@pytest.mark.plant
def test_a_spec_that_leaves_something_out_is_refused():
    silent = replace(VBLANK.spec, callee_stubs=(), exit_pcs=())
    found = "\n".join(spec_problems(VBLANK.rom, silent))
    assert "it calls 0x1340" in found and "it leaves to 0x1e7a" in found
    assert spec_problems(VBLANK.rom, VBLANK.spec) == []


@pytest.mark.plant
def test_an_input_that_the_spec_does_not_name_gives_no_verdict(compiler):
    blind = replace(CAMERA.spec, ram_inputs=CAMERA.spec.ram_inputs[:1])
    found = verify_m68k_routine(CAMERA.rom, blind, CAMERA.source, tools=compiler)
    assert not found.accepted and "the original reads what the spec does not declare" in found.texts[0]


@pytest.mark.plant
def test_no_more_devices_are_scripted_than_the_runner_has_room_for():
    rows = [{"addr": 0xA00000 + 2 * number, "ready": [0]} for number in range(63)]
    good = {"symbol": "CameraSum", "entries": [BASE], "span_va": BASE, "span_bytes": 14, "cycles_fixed": 52}
    assert len(parse_spec(good | {"mmio_scripts": rows[:62]}).mmio_scripts) == 62
    with pytest.raises(SchemaError, match="at most 62"):
        parse_spec(good | {"mmio_scripts": rows})


def manifest(**changes) -> dict:
    notes = {"BYTES": 14, "CYCLES": 52, "DEFER_VINT": 0, "DEVICE": 0}
    other = {"BYTES": 16, "CYCLES_MIN": 20, "CYCLES_MAX": 40}
    whole = {
        "sha256": hashlib.sha256(CAMERA.rom).hexdigest(),
        "functions": {"0x000400": "CameraSum", "0x00040e": "Next"},
        "defines": {f"CameraSum_{name}": value for name, value in notes.items()}
        | {f"Next_{name}": value for name, value in other.items()},
        "sources": ["camera.c"],
    }  # fmt: skip
    for key, value in changes.items():
        part = whole["functions"] if key.startswith("0x") else whole if key in whole else whole["defines"]
        part[key] = value
    return whole


@pytest.mark.plant
@pytest.mark.parametrize(
    ("change", "text"),
    [
        ({}, None), ({"CameraSum_CYCLES": 54}, "CYCLES is 54"), ({"CameraSum_CYCLES": 53}, "odd or outside"),
        ({"CameraSum_BYTES": 16}, "BYTES is 16"), ({"CameraSum_DEVICE": 1}, "DEVICE is 1"),
        ({"Next_BYTES": 3}, "no routine's length|not a routine's length"), ({"Next_CYCLES_MAX": 20}, "not below"),
        ({"Next_CYCLES": 20}, "either CYCLES"), ({"sha256": "0" * 64}, "another cartridge"),
    ],
)  # fmt: skip
def test_the_manifest_has_to_agree_with_the_spec(work, change, text):
    path = work / "manifest.json"
    path.write_text(json.dumps(manifest(**change)))
    peers, problems = check_manifest(path, CAMERA.rom, CAMERA.spec)
    assert peers[0][:2] == ("Next", 0x40E)
    assert bool(problems) == bool(text) and (not text or re.search(text, "\n".join(problems))), problems


@pytest.mark.plant
def test_a_manifest_that_is_none_is_bad_input(work):
    path = work / "manifest.json"
    for change in ({"CameraSum_COLOR": 1}, {"0x000500": "Next"}, {"functions": []}, {"functions": {"0x400": "Other"}}):
        path.write_text(json.dumps(manifest(**change)))
        with pytest.raises(SchemaError):
            check_manifest(path, CAMERA.rom, CAMERA.spec)


# --- the command


def files(work, source: str, rows: dict) -> list[str]:
    spec = {"symbol": "CameraSum", "entries": ["0x400"], "span_va": "0x400", "span_bytes": 14, **CAMERA.facts}
    (work / "rom.md").write_bytes(CAMERA.rom)
    (work / "spec.json").write_text(json.dumps(spec))
    (work / "camera.c").write_text(source)
    (work / "manifest.json").write_text(json.dumps(rows))
    names = {"--rom": "rom.md", "--spec": "spec.json", "--source": "camera.c", "--manifest": "manifest.json"}
    return ["m68k-verify", *(part for key, name in names.items() for part in (key, str(work / name)))]


def test_the_command_accepts_a_routine_that_matches(work, compiler, capsys):
    assert dp.main([*files(work, CAMERA.source, manifest()), "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["accepted"] and shown["entries"][0]["blocks"] == [1, 1] and shown["manifest"] == []


@pytest.mark.plant
def test_the_command_tells_a_mismatch_from_bad_input(work, compiler, capsys):
    wrong = CAMERA.source.replace("0xFFFFEE82u", "0xFFFFEE80u")
    assert dp.main(files(work, wrong, manifest())) == 1
    assert "MISMATCH CameraSum" in capsys.readouterr().out
    assert dp.main(files(work, CAMERA.source, manifest(**{"0x000408": "Early"}) | {"defines": manifest(
        Early_BYTES=8, Early_CYCLES=20)["defines"]})) == 1  # fmt: skip
    assert "overlaps Early 0x408..0x410" in capsys.readouterr().out
    command = files(work, CAMERA.source, manifest())
    (work / "rom.md").write_bytes(b"\0" * 0x400)
    assert dp.main(command) == 2
    (work / "rom.md").unlink()
    assert dp.main(command) == 2
    with pytest.raises(SystemExit) as error:
        dp.main(["m68k-verify", "--rom", "rom.md"])
    assert error.value.code == 2
