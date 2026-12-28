"""Regression cases for Xenon bounds, SH-1 verification, stage isolation and CLI gates."""
from __future__ import annotations

import json
import stat
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

import pytest

import dp
from compilers.sh2.drivers import Sh2Compiler, staged
from core.broker_ghidra import HeadlessBackend
from core.stamp import hash_tree
from core.onboard.starter_rate import rate
from matching.sh.fixtures import TEXT_VA, coff_first_alone, coff_pair, patched, shc_leaf
from matching.sh.standin import verify_with_standins
from matching.sh.verify import CPU, verify_sh_tu
from matching.x360.code_map import CODE, TABLE
from matching.x360.switch_plants import BASE, BRANCHES, CASES, FAULTS, HELPERS, WIDTHS, switch
from games.bw1.replay import _history, replay
from projects.sh2.cpu_plants import instruction
from projects.sh2.manifest import Manifest, Unit, _judge, read_workspace


@pytest.mark.parametrize("branch", BRANCHES)
@pytest.mark.parametrize("width", WIDTHS)
def test_switch_bound_uses_the_edge_that_reaches_bctr(branch, width):
    found = switch(width, branch)
    table, = found.tables
    assert table.is_bounded and table.targets == CASES and table.size == width * 3
    assert found.table_ranges == [range(0x40, 0x40 + width * 3)]
    assert found.offsets(TABLE) == list(range(0x40, 0x40 + width * 3, 4))
    assert all(found.marks[(target - BASE) // 4] == CODE for target in CASES)


@pytest.mark.plant
@pytest.mark.parametrize("fault", FAULTS)
@pytest.mark.parametrize("width", WIDTHS)
@pytest.mark.parametrize("branch", BRANCHES)
def test_reject_unsafe_table_even_if_the_first_two_cases_are_plausible(fault, width, branch):
    found = switch(width, branch, fault)
    assert found.unresolved == [BASE + 4 * found.words.index(0x4E800420)]
    assert not found.tables and TABLE not in found.marks and not found.tail_jumps


@pytest.mark.plant
@pytest.mark.parametrize("branch", BRANCHES)
@pytest.mark.parametrize("fault,helper", HELPERS.items())
def test_case_helper_is_traversed_even_when_it_overlaps_the_table(branch, fault, helper):
    found = switch(4, branch, fault)
    assert found.unresolved == [BASE + 4 * found.words.index(0x4E800420)]
    assert not found.tables and TABLE not in found.marks and not found.tail_jumps
    assert set(range(helper, max(helper, 0x40) + 16, 4)) <= set(found.offsets(CODE))


@pytest.mark.parametrize("variant", ["case repeats guard", "write other field", "nonrecording vector"])
@pytest.mark.parametrize("width", WIDTHS)
@pytest.mark.parametrize("branch", BRANCHES)
def test_guard_still_proves_the_bound(variant, width, branch):
    found = switch(width, branch, variant)
    table, = found.tables
    assert table.is_bounded and table.targets == CASES and not found.unresolved


@pytest.mark.plant
@pytest.mark.parametrize("word", [0x0127, 0x312D, 0x3125, 0x0123, 0x0103, 0x4110, 0x012F, 0x8D00, 0x8F00])
@pytest.mark.parametrize("flag", ["-m1", "-cpu=sh1"])
def test_sh1_rejects_even_byte_identical_sh2_code(word, flag):
    fx = instruction(word)
    assert fx.verify().is_whole_file
    report = verify_sh_tu(fx.unit, fx.image, fx.tu, {}, flags=[flag])
    assert report.codes == {CPU} and report.issues[0].va == TEXT_VA
    assert not report.function_verified("f")


def test_manifest_passes_sh1_selection_to_verification():
    fx = instruction(0x0127)
    unit = Unit("f.c", fx.tu, ("f",))
    sources = {"f.c": b"void f(void) {}\n"}
    manifest = Manifest(fx.image, "gnu_sh_2.6.3", ("-m1",), {}, {}, sources, {}, (unit,))
    result = _judge(manifest, unit, fx.unit, read_workspace({}, sources))
    assert result.status == "MISMATCH" and result.report.codes == {CPU}


def test_data_and_standins_are_not_compiled_sh1_instructions():
    fx = shc_leaf()
    changes = {0x10: bytes.fromhex("0127 4110")}
    fx = replace(fx, content=replace(fx.content, code=patched(fx.content.code, changes)),
                 retail=patched(fx.retail, changes))
    assert verify_sh_tu(fx.unit, fx.image, fx.tu, fx.symbols, flags=["-m1"]).is_whole_file
    pair = coff_pair()
    pair = replace(pair, retail=patched(pair.retail, {0x10: bytes.fromhex("0127")}))
    report = verify_with_standins(coff_first_alone(), pair.image, pair.tu, pair.symbols,
                                  ["fn_1"], flags=["-cpu=sh1"])
    assert report.verified and report.standins == ("fn_2",)


def test_stages_share_only_read_only_inputs_and_rekey_on_changed_content(tmp_path):
    tool, header = tmp_path / "shc.exe", tmp_path / "defs.h"
    tool.write_bytes(b"first")
    header.write_bytes(b"first")
    compiler = Sh2Compiler("private", "shc", (tool,), "same", (("sdk/defs.h", header),))
    barrier = Barrier(2)

    def stage_for(text):
        with staged(compiler, timeout_s=7.5) as stage:
            stage._write(text, {"mine.h": text})
            barrier.wait(10)
            assert stage.timeout_s == 7.5
            assert (stage.folder / "i/mine.h").read_text() == text
            assert (stage.folder / "work.c").read_text() == text
            return stage.folder, stage.installation

    with ThreadPoolExecutor(2) as pool:
        (left, a), (right, b) = pool.map(stage_for, ("left", "right"))
    assert left != right and not left.exists() and not right.exists()
    with staged(compiler) as again:
        assert a == b == again.installation
        assert not (a / "b/shc.exe").stat().st_mode & stat.S_IWUSR
        assert not (a / "h/sdk/defs.h").stat().st_mode & stat.S_IWUSR
    header.write_bytes(b"other")
    with staged(compiler) as changed:
        assert changed.installation != a and (a / "h/sdk/defs.h").read_bytes() == b"first"
        assert (changed.installation / "h/sdk/defs.h").read_bytes() == b"other"
    tool.write_bytes(b"other")
    with staged(compiler) as latest:
        assert latest.installation != changed.installation
        assert (latest.installation / "b/shc.exe").read_bytes() == b"other"


def test_headless_start_failure_clears_folder_and_releases_it(tmp_path):
    binary = tmp_path / "image"
    binary.write_bytes(b"MZ" + bytes(62))
    backend = HeadlessBackend(binary, Path("absent"))
    assert backend._folder is None
    with patch("core.broker_ghidra.SandboxExec.start", side_effect=OSError("plant")) as launch:
        with pytest.raises(OSError, match="plant"):
            backend.start()
    assert backend._folder is None and backend._process is None
    assert not Path(launch.call_args.args[0][1]).parent.exists()
    backend.close()


@pytest.mark.plant
def test_replay_reads_the_commit_even_with_a_dirty_worktree(tmp_path, capsys):
    _history(tmp_path)
    original = hash_tree(tmp_path)
    clean, bad, earlier = replay(tmp_path, [])
    assert clean.passed and earlier.passed and not bad.passed
    assert clean.change.old == bad.change.ref and bad.change.old == earlier.change.ref
    args = ["gate", "--replay", "--repo", str(tmp_path), "--ref"]
    assert dp.main([*args, bad.change.ref, "--json"]) == 1
    assert "unannotated-data" in json.loads(capsys.readouterr().out)["gates"]["replay"]["commits"][0]["bans"][0]
    assert dp.main([*args, earlier.change.ref]) == 0
    assert dp.main([*args, "missing-ref"]) == 2
    assert dp.main(args[:-1] + ["--ref=--output=oops"]) == 2
    assert hash_tree(tmp_path) == original


@pytest.mark.parametrize("compiled,total,passes", [(0, 0, False), (18, 19, False), (19, 20, True),
                                                    (20, 20, True), (949, 1000, False)])
def test_starter_threshold_does_not_round_up(compiled, total, passes):
    assert rate({str(i): i < compiled for i in range(total)})["passed"] is passes


def test_starter_gate_counts_each_failed_file(tmp_path, monkeypatch):
    def compile_each(sources):
        return {name: text == "valid" for name, text in sources.items()}

    monkeypatch.setattr("core.onboard.starter_rate.compile_starters", compile_each)
    args = ["gate", "--starter-rate", "--starters", str(tmp_path)]
    for i in range(20):
        path = tmp_path / str(i) / "starter.cpp"
        path.parent.mkdir()
        path.write_text("broken" if i == 0 else "valid")
    assert dp.main(args) == 0
    path.write_text("broken")
    assert dp.main(args) == 1
