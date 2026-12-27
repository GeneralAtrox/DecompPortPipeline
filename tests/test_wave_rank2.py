"""Scoped packets, calibration, host evidence and content-preserving stat checks."""
from __future__ import annotations

import os
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

import dp
from core import process_share, wave_check, wave_stamp
from core.broker import BrokerAnalysis
from core.broker_zword import ZwordDecompResult
from core.header_snapshot import SnapshotError, assert_intact, create_snapshot
from core.orch import Orchestrator
from core.orch_types import FunctionTask, Hooks, Prepared
from core.prepare import OUTPUT, prepare
from core.prepare_inputs import unit_manifest
from core.prepare_plants import scoped_plants
from core.sandbox import CheckResult
from core.wave_calibrate import CalibrationError, calibrate
from core.wave_calibrate_plants import calibration_plants, dead_end_plants
from core.wave_project import load_wave, wave_hooks
from core.worker_policy import STRICT
from matching.doctor_fixtures import has_msvc
from matching.fast_verify import verify_slice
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


def test_snapshot_rereads_only_a_changed_file_and_catches_restored_time(work):
    headers = work / "include"
    headers.mkdir()
    for name in ("first.h", "other.h"):
        (headers / name).write_bytes(b"int a;")
    folder = create_snapshot(work, "v1", [headers], [])
    header = folder / "headers/include/first.h"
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
    with pytest.raises(CalibrationError):
        Orchestrator(bad, work).run_wave(tasks)
    assert calibrate([replace(t, header_wave_id="changed") for t in tasks], bad, host.sources,
                     host.attempts, host.ram_brake) == (0, 0)


def test_wave_calibration_cli_exit_and_explicit_skip(work, capsys):
    with patch("core.wave_project.load_wave", return_value=(work, {}, [])), patch(
        "core.orch.calibrate", side_effect=CalibrationError("calibration failed")
    ):
        args = ["wave", "--project", str(work)]
        assert dp.main(args) == 2
        assert "calibration failed" in capsys.readouterr().err
        assert dp.main([*args, "--skip-calibrate"]) == 0
