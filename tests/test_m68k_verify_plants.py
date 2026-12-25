"""The MC68000 judge: its planted faults, its lint, the manifest, and `dp.py m68k-verify`."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace

import pytest

import dp
from core.codec import SchemaError
from matching.m68k_msvc import installed_toolset
from matching.m68k_plant_code import BASE, CAMERA, LEAVES
from matching.m68k_plant_controls import CONTROLS, SPRITES, VBLANK, WAVE
from matching.m68k_plants import FAULTS, run_planted_self_test
from matching.m68k_spec import parse_spec
from matching.m68k_vectors import start_of, synthesize_m68k_vectors
from matching.m68k_verify import spec_problems, verify_m68k_routine
from matching.multi_ver import CompilerUnavailable
from projects.m68k_lint import lint_m68k_source
from projects.m68k_manifest import check_manifest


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
def test_the_plants_are_fourteen_and_four(planted):
    report = planted.report
    assert (report.planted, report.rejected, report.controls) == (14, 14, 4)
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
    ],
)
def test_the_lint_bans(old, new, text):
    assert old in SPRITES.source
    found = bans(SPRITES, SPRITES.source.replace(old, new, 1))
    assert re.search(text, found), found


def test_the_lint_lets_correct_routines_through():
    for routine in (*CONTROLS.values(), *LEAVES):
        assert bans(routine, routine.source) == "", routine.name
    small = "static const u16 heights[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};\n"
    source = SPRITES.source.replace("static void put_cell", small + "static void put_cell")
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
