"""Scoped packets, calibration, host evidence and content-preserving stat checks."""
from __future__ import annotations

import os
import time
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

import dp
from core import process_share
from core.wave import check as wave_check, stamp as wave_stamp
from core.broker import BrokerAnalysis
from core.broker_zword import ZwordDecompResult
from core.filelock import read_json, write_json
from core.headers.snapshot import SnapshotError, assert_intact, create_snapshot
from core.wave.orch import Orchestrator
from core.wave.orch_matched import RetryLater
from core.wave.orch_support import read_ledger, record_entry
from core.wave.orch_types import FunctionTask, Hooks, Prepared
from core.onboard.prepare import OUTPUT, prepare
from core.onboard.prepare_inputs import unit_manifest
from core.onboard.prepare_plants import scoped_plants
from core.ram_brake import RamBrakeTimeoutError
from core.worker.sandbox import CheckResult
from core.wave.calibrate import CalibrationError, calibrate
from core.wave.calibrate_plants import calibration_plants, dead_end_plants
from core.wave.wave_plants import snapshot_plants
from core.wave.project import load_wave, wave_hooks
from core.worker.policy import STRICT
from matching.doctor.doctor_fixtures import has_msvc
from matching.fast_verify import verify_slice
from matching.multi_ver import CompilerUnavailable
from matching.plants import _record, embedded_table
from matching.verify_input_plants import _Files
from symbols.plant_report import judge_plants
from tests.test_prepare_cli import workspace

pytestmark = pytest.mark.plant


@pytest.mark.parametrize("command", ["wave", "prepare", "onboard", "verify"])
def test_missing_project_in_directory(work, capsys, command):
    extra = ["--compiled", "missing", "--symbol", "f"] if command == "verify" else []
    assert dp.main([command, "--project", str(work), *extra]) == 2
    error = capsys.readouterr().err
    assert "project.json" in error and "Permission denied" not in error


def test_verify_directory(work):
    files = _Files(work)
    Path(files.hint("good.txt")).rename(work / "project.json")
    assert dp.main(["verify", "--project", str(work), "--compiled", files.compiled,
                    "--symbol", "f", "--build", "V1"]) == 0


def test_unit_cache_and_references():
    report = scoped_plants()
    assert report.passed, report


def test_units_coexist_and_reference_is_sealed(work):
    root = workspace(work).parent
    assert dp.main(["onboard", "--project", str(root), "--until", "ingest"]) == 0
    broker = Mock()
    opaque = ZwordDecompResult("id", 1, "void f() { __opaque(fld); }", "", (), (), "ok", 0)
    broker.analyze_function.return_value = BrokerAnalysis(1, "f", opaque, None, None, 0)
    for unit in ("Abode", "Villager"):
        prepare(root, unit, ghidra=False, broker_factory=lambda *_: broker)
    assert not (root / OUTPUT / "index.json").exists()
    for unit, count in (("Abode", 5), ("Villager", 3)):
        assert unit_manifest(root / OUTPUT, unit).is_file()
        _, specs, _ = load_wave(root, unit)
        assert len(specs) == count
        packet = wave_hooks(specs).prepare(next(iter(specs.values())).task)
        assert packet.sealed_files()["reference.asm"]
        assert all(word in packet.dossier for word in ("x87", "__opaque", "Ghidra", "Mac"))
    assert unit_manifest(work, "../../outside").parent == work / "units"


def test_full_prepare_supersedes_units_and_uses_newest_current_index(work):
    root = workspace(work).parent
    folder = root / OUTPUT
    for unit in ("Abode", "Villager", None):
        prepare(root, unit, ghidra=False, broker_factory=lambda *_: None)
    assert not list((folder / "units").glob("*.json"))
    full = folder / "index.json"
    scoped = unit_manifest(folder, "Abode")
    stamp = full.stat().st_mtime_ns
    index = read_json(full)
    names = load_wave(root, "Abode")[1]
    rows = [r for r in index["functions"] if r["name"] in names]
    assert len(rows) == 5
    one = dict(index, unit="Abode", functions=rows[:1])
    for delta, changes, count in (
        (-1_000_000_000, {}, 5), (0, {}, 5), (1_000_000_000, {}, 1),
        (1_000_000_000, {"sdk_key": "old"}, 5), (1_000_000_000, {"ingest_key": "old"}, 5),
    ):
        write_json(scoped, dict(one, **changes))
        os.utime(scoped, ns=(stamp, stamp + delta))
        assert len(load_wave(root, "Abode")[1]) == count


@pytest.mark.skipif(not has_msvc(), reason="MSVC 6 is unavailable")
def test_rapid_restored_mtime_at_compile_boundary(work):
    report = judge_plants(*snapshot_plants(work, repeats=128))
    assert report.passed, report


@pytest.mark.parametrize("recent", ["mtime", "change"])
def test_racy_digest_never_becomes_a_cache_hit(work, recent):
    path = work / "value.h"
    path.write_bytes(b"old")
    now = time.time_ns()
    stamp = (now if recent == "mtime" else 1, 3, 1, 1, now if recent == "change" else 1)
    with patch.object(wave_stamp, "_stamp", return_value=stamp), patch.object(
        wave_stamp, "time_ns", side_effect=[now, now + 1_000_000_000]
    ):
        before = wave_stamp.stamped_hash(path)
        path.write_bytes(b"new")
        assert wave_stamp.stamped_hash(path) != before


def test_snapshot_rereads_only_a_changed_file_and_catches_restored_time(work):
    headers = work / "include"
    headers.mkdir()
    for name in ("first.h", "other.h"):
        (headers / name).write_bytes(b"int a;")
    folder = create_snapshot(work, "v1", [headers], [])
    header = folder / "headers/include/first.h"
    time.sleep(wave_stamp._RACY_NS / 1e9 + 0.01)  # both original files are cacheable
    with patch.object(wave_stamp, "hash_file", wraps=wave_stamp.hash_file) as hashes:
        def check():
            assert_intact(folder, "in test", digest=wave_stamp.stamped_hash)

        check()
        check()
        assert hashes.call_count == 2
        old = header.stat()
        header.chmod(0o600)
        header.write_bytes(b"int b;")
        os.utime(header, ns=(old.st_atime_ns, old.st_mtime_ns))
        header.chmod(0o444)
        with pytest.raises(SnapshotError, match="headers were changed"):
            check()
        assert hashes.call_count == 3
        header.chmod(0o600)
        header.write_bytes(b"int a;")
        header.chmod(0o444)
        check()
        more = header.with_name("new.h")
        more.write_bytes(b"int c;")
        with pytest.raises(SnapshotError, match="headers were changed"):
            check()


@pytest.mark.parametrize("case", ["broken", "busy", "pagefile"])
def test_pool_fallback_preserves_order_and_admits_only_remaining_rows(monkeypatch, case):
    module = process_share
    monkeypatch.setattr(module, "_workers", lambda count: 2)
    slot = Mock(return_value=nullcontext())
    if case == "busy":
        slot.side_effect = TimeoutError
    monkeypatch.setattr(module, "heavy_slot", slot)
    ram = SimpleNamespace(total=20 << 30, available=16 << 30)
    swap = SimpleNamespace(total=10 << 30, free=0 if case == "pagefile" else 8 << 30)
    monkeypatch.setattr(module.psutil, "virtual_memory", lambda: ram)
    monkeypatch.setattr(module.psutil, "swap_memory", lambda: swap)
    with patch.object(module, "ProcessPoolExecutor") as pool, patch.object(module, "RamBrake") as brake:
        first, lost = Mock(), Mock()
        first.result.return_value = 1
        lost.result.side_effect = module.BrokenProcessPool()
        pool.return_value.__enter__.return_value.submit.side_effect = [first, lost, Mock()]
        rows = [(-n,) for n in range(1, 5)]
        assert list(module.share(abs, rows, is_long=True)) == [1, 2, 3, 4]
        assert pool.called == (case == "broken")
        assert brake.return_value.admit.call_count == (3 if case == "broken" else 4)
        slot.assert_called_once()


def test_embedded_table_both_directions():
    target, compiled = embedded_table(True)
    for left, right in ((target, compiled), (compiled, target)):
        report = verify_slice(left, right)
        assert report.exact_bytes and not report.exact_relocs and not report.verified
        assert report.mismatch_class and not report.mismatch_class.schedule_perm
        assert "reference" in report.diff_shapes and report.sem_excess == 0
    assert verify_slice(*embedded_table(False)).verified


def test_evidence_from_full_listing_of_worst_build(monkeypatch):
    def pair(code):
        return _record("x86_32", bytes.fromhex(code), [])

    target = pair("89 c1 c3")
    bad = verify_slice(target, pair("50 89 c2 c3"))
    assert bad.sem_excess == 1
    reports = iter([verify_slice(target, target), bad])
    monkeypatch.setattr(wave_check, "_one", lambda *_: ("", next(reports), "", False))
    builds = [SimpleNamespace(policy=STRICT, job=SimpleNamespace(build_id=b)) for b in "ab"]
    result = wave_check.check_builds(builds, b"", workers=1)
    assert result.mismatch_class == bad.mismatch_class and result.sem_excess == 1


@pytest.mark.parametrize("group", [dead_end_plants, calibration_plants])
def test_wave_plants(work, group):
    if group is calibration_plants and not has_msvc():
        pytest.skip("MSVC 6 is unavailable")
    report = judge_plants(*group(work))
    assert report.passed, report


def test_caps_and_no_writes_on_calibration_failure(work):
    tasks = [FunctionTask(f"{tag}{i}", header_wave_id="h") for i in range(10) for tag in "mo"]
    calls = []

    def check(task, data):
        calls.append(task.fn_id)
        return CheckResult(1, True) if task.fn_id.startswith("m") else CheckResult(0.5)

    hooks = Hooks(lambda _: Prepared("int f() { return 1; }", "", "", ""), check)
    host = Orchestrator(hooks, work)
    host.run_wave(tasks)
    calls.clear()
    assert calibrate(tasks, hooks, host.sources, host.attempts, host.ram_brake) == (8, 4)
    assert len(set(calls)) == 12
    bad = replace(hooks, check=lambda *_: CheckResult(0.5, has_transient=True))
    with pytest.raises(RetryLater):
        Orchestrator(bad, work).run_wave(tasks)
    assert calibrate([replace(t, header_wave_id="changed") for t in tasks], bad, host.sources,
                     host.attempts, host.ram_brake) == (0, 0)


@pytest.mark.parametrize(("case", "code"), [
    ("compiler", 4), ("ram", 4), ("partial", 4), ("io", 4), ("contradiction", 2),
])
def test_calibration_outcomes_through_cli(work, capsys, case, code):
    task = FunctionTask("f", header_wave_id="h")
    check = Mock(return_value=CheckResult(1, True))
    hooks = Hooks(lambda _: Prepared("int f() { return 1; }", "", "", ""), check)
    assert Orchestrator(hooks, work).run_wave([task]).entries["f"].is_match
    before = read_ledger(work)
    check.reset_mock()
    check.return_value = CheckResult(0.75, has_transient=case == "partial")
    if case == "compiler":
        check.side_effect = CompilerUnavailable("compiler offline")
    if case == "io":
        check.side_effect = OSError("read failed")
    brake = patch("core.ram_brake.RamBrake.admit", side_effect=RamBrakeTimeoutError("busy"))
    with (
        patch("core.wave.project.load_wave", return_value=(work, {"f": SimpleNamespace(task=task)}, [])),
        patch("core.wave.project.wave_hooks", return_value=hooks),
        brake if case == "ram" else nullcontext(),
    ):
        assert dp.main(["wave", "--project", str(work)]) == code
    assert check.call_count == (0 if case == "ram" else 1)
    assert ("calibration failed" if code == 2 else "calibration incomplete") in capsys.readouterr().err
    assert read_ledger(work) == before


def test_wave_calibration_cli_exit_and_explicit_skip(work, capsys):
    with patch("core.wave.project.load_wave", return_value=(work, {}, [])), patch(
        "core.wave.orch.calibrate", side_effect=CalibrationError("calibration failed")
    ):
        args = ["wave", "--project", str(work)]
        assert dp.main(args) == 2
        assert "calibration failed" in capsys.readouterr().err
        assert dp.main([*args, "--skip-calibrate"]) == 0


@pytest.mark.plant
def test_unknown_local_model_stops_before_calibration(work, capsys):
    status = SimpleNamespace(reachable=True, models=("installed",), warnings=())
    with patch("core.worker.local.probe_local_server", return_value=status), patch("core.wave.orch.calibrate") as run:
        assert dp.main(["wave", "--project", str(work), "--local-provider", "ollama", "--local-model", "typo"]) == 2
        run.assert_not_called()
    assert "typo" in capsys.readouterr().err


def test_unchanged_reuse_skips_ledger_write(work):
    task = FunctionTask("f", header_wave_id="old")
    hooks = Hooks(lambda _: Prepared("int f() { return 1; }", "", "", ""), lambda *_: CheckResult(1, True))
    host = Orchestrator(hooks, work)
    host.run_wave([task])
    with patch("core.wave.orch.record_entry", wraps=record_entry) as save:
        assert host.run_wave([task]).reused == ("f",)
        save.assert_not_called()
        host.run_wave([replace(task, header_wave_id="new")])
        save.assert_called_once()
    assert read_ledger(work).functions["f"].header_wave_id == "new"


@pytest.mark.plant
def test_profile_precedence_and_isolation(work, monkeypatch, capsys):
    import json
    from core.config import load_config
    from core.schema import PROJECT_SCHEMA, BinarySpec, BuildSpec, ProjectConfig
    from core.wave import profile
    from core.wave.project import WaveSpecs

    config = load_config(dp.REPO / "config.json")
    build = BuildSpec("target", "target", "pe", "x86_32", (BinarySpec("main", "main"),))
    project = ProjectConfig(PROJECT_SCHEMA, "arbitrary", "fixture", build.id, (build,))
    monkeypatch.setattr(profile, "GAMES", work)
    monkeypatch.setitem(profile.CONSOLE_LIMITS, "win32_x86", {"max_attempts": 7, "max_stalls": 3})
    path = work / "fixture" / "wave_profile.json"
    write_json(path, {"max_attempts": 9})
    resolved = profile.resolve_profile(config, project)
    assert resolved == profile.resolve_profile(config, replace(project, name="another"))
    assert resolved.settings.limits == replace(resolved.agnostic, max_attempts=9, max_stalls=3)
    with patch("core.wave.project.load_wave", return_value=(work, WaveSpecs(resolved), [])):
        assert dp.main(["wave", "--project", str(work), "--json"]) == 0
    layers = json.loads(capsys.readouterr().out)["profile"]
    assert layers["agnostic"]["limits"]["max_attempts"] == config.max_attempts
    assert layers["console"]["overrides"]["max_attempts"] == 7
    assert layers["game"]["overrides"]["max_attempts"] == layers["resolved"]["max_attempts"] == 9
    for key in ("ledger", "cache", "worker_modes"):
        write_json(path, {key: "invalid"})
        with pytest.raises(ValueError, match="unknown wave limit"):
            profile.resolve_profile(config, project)


@pytest.mark.parametrize(("arch", "fmt", "compiler", "console"), [
    ("mips_32_le", "elf", "mwps2_3.0", "ps2_ee"),
    ("ppc_32_be", "dol", "", "gc_ppc"),
    ("ppc_xenon_be", "pe", "", "x360_xenon"),
    ("sh4_le", "raw", "", "dreamcast_sh4"),
    ("m68k_be", "rom", "", "md_m68k"),
    ("ppc_32_be", "pef", "", "ppc_32_be"),
])
def test_console_is_target_derived(arch, fmt, compiler, console):
    from core.wave.profile import console_of

    assert console_of(SimpleNamespace(arch=arch, format=fmt, default_compiler=compiler)) == console
