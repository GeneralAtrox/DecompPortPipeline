"""Generated x86 bytes and compile-only MSVC trials."""
import base64
import json
from dataclasses import replace

import pytest

from core.headers.header_plants import request
from core.headers.promote_wave import promote_wave
from core.headers.requests import QueuedRequest, list_requests
from core.headers.snapshot import verify_snapshot_intact
from core.onboard.headers import current_wave
from core.onboard.onboard import open_workspace, run_onboard
from core.wave.check import check_builds
from core.wave.project import load_wave
from core.worker.sandbox import SandboxSession, WorkerSandbox, WorkerTurn
from symbols.cold.bridge import seed_cold_headers
from symbols.cold.bridge_plants import run_cold_bridge_plants, target
from tests.binary_fixtures import COFF_RDATA, COFF_TEXT, Sec, pe_file
from tests.test_header_promotion_loop import SOURCE, cli, fixture, image


@pytest.mark.parametrize("enabled", [False, True])
def test_seed_precedes_freeze(work, enabled):
    text, data = target().sections
    (work / "sample.bin").write_bytes(pe_file([
        Sec(text.name, text.data, COFF_TEXT, va=text.va),
        Sec(data.name, data.data, COFF_RDATA, va=data.va),
    ]))
    (work / "include").mkdir()
    (work / "include/base.h").write_text("struct Base {};")
    build = dict(id="V1", role="target", format="pe_coff", arch="x86_32",
                 default_compiler="msvc6.5_sp5", base_cflags=[],
                 binaries=[dict(name="sample.bin", path="sample.bin")])
    path = work / "project.json"
    path.write_text(json.dumps(dict(schema="decompile-pipeline-project/1", name="fixture",
                                    adapter="fixture", primary_build="V1", builds=[build],
                                    header_roots=["include"])))
    assert run_onboard(str(path), "headers", True, cold_headers=enabled) == 0
    parent, _ = current_wave(open_workspace(path))
    assert parent.name == "wave-001" and verify_snapshot_intact(parent)
    assert (parent / "headers/include/cold_seed.h").exists() == enabled


def test_plants():
    report = run_cold_bridge_plants()
    assert report.planted >= 6 and report.controls >= 2 and report.passed, report


def test_witnesses_and_caller_threshold(work):
    result = seed_cold_headers(target(), work, build_id="V1", min_callers=3)
    field, = result.program.classes[0].fields
    assert field.witnesses == ((0x401000, 0x401000), (0x401004, 0x401004))
    assert "pad_0x08[4]" in result.path.read_text()


def test_other_arch_is_empty(work):
    result = seed_cold_headers(image("x86_64", "c3"), work, build_id="V1")
    assert not result.path and not (work / "cold_seed.h").exists()


@pytest.mark.parametrize("broken", [False, True])
def test_real_staged_worker(work, capsys, broken):
    path, name, evidence, _, _ = fixture(work, False, True, False)
    summary = cli(capsys, path, "prepare", "--no-ghidra", "--include-dir", str(work / "shared"))
    assert summary["wave_id"] == "wave-001"
    spec = load_wave(path)[1][name]
    change = replace(request("magic", "unsigned int magic", "0x10", "Item"),
                     function=name, evidence=(evidence,))
    starter = SOURCE.encode()
    candidate = starter.replace(b"field_0x10", b"magic").replace(b"*p", b"*s").replace(b"p->", b"s->")
    if broken:
        candidate = candidate.replace(b"s->a", b"s->missing")

    def check(data):
        return check_builds(spec.sealed_builds(), data, snapshot=spec.snapshot)

    def worker(turn):
        turn.sandbox.write_work(candidate)
        return WorkerTurn(15, change)

    baseline = check(starter)
    assert baseline.match_ratio > 0 and not baseline.verified
    sealed = dict.fromkeys(('check.py', 'lean_context.h', 'dossier.md'), '')
    with WorkerSandbox(sealed, starter, key=str(work), policy=spec.task.policy) as sandbox:
        outcome = SandboxSession(sandbox, worker, check, baseline=baseline, workspace=work).run()
        assert outcome.outcome == "HEADER_REQUEST" and outcome.history == (0.0,)
        assert outcome.pending_source == candidate
        assert sandbox.read_submission() == outcome.best_source == starter
    item, = list_requests(work)
    assert item.status == "staged" and base64.b64decode(item.pending_source_b64) == candidate
    old = item.to_json()
    del old["pending_source_b64"]
    assert QueuedRequest.from_json(old).pending_source_b64 is None
    result = promote_wave(path)
    assert verify_snapshot_intact(spec.snapshot)
    if broken:
        assert not result.passed and "pending caller failed" in result.rejected["magic"], result
        assert list_requests(work)[0].status == "rejected"
        assert not (spec.snapshot.parent / "wave-002").exists()
    else:
        assert result.passed and result.snapshot.name == "wave-002", result
        assert result.applied == ("magic",)
        assert "unsigned int magic" in (result.snapshot / "headers/include/Item.h").read_text()
        assert verify_snapshot_intact(result.snapshot)
