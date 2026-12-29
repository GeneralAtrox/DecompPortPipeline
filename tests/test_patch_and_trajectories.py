"""Compact model output, compiler batching and clean-room transition capture."""
import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from core.cleanroom import CleanRoomViolation
from core.run_scope import plant_run
from core.worker.local import LocalModelConfig, _payload, make_local_worker
from core.worker.local_plants import GOOD, STARTER, TASK, Answer, mock_server
from core.worker.patch_mode import PatchEdit, PatchError, apply_edits, evaluate_patch_candidates, parse_edits
from core.worker.patch_trajectories_plants import FIELDS, edit, run_patch_trajectory_plants
from core.worker.sandbox import WorkerRequest, WorkerSandbox
from core.worker.trajectories import TrajectoryRecord, TrajectoryRecorder, should_record


@pytest.mark.plant
def test_patch_trajectory_plants():
    report = run_patch_trajectory_plants()
    assert report.passed and report.rejected == 23 and report.controls == 6, report


@pytest.mark.parametrize("rows", [
    [], None, {}, ["x"], [{}], [{"find": "", "replace": ""}], [{"find": 1, "replace": ""}],
    [{"find": "a", "replace": None}], [{"find": "a", "replace": "b", "x": 1}],
    [{"find": "a", "replace": "b"}] * 17,
])
def test_strict_edits(rows):
    with pytest.raises(PatchError):
        parse_edits({"edits": rows})


def test_sequential_and_atomic():
    edits = [PatchEdit("0", "71"), PatchEdit("1", "")]
    assert apply_edits(STARTER, edits) == GOOD
    with pytest.raises(PatchError, match="target not found"):
        apply_edits(STARTER, edits + [PatchEdit("0", "2")])
    with pytest.raises(CleanRoomViolation):
        apply_edits("bw2modX", [PatchEdit("X", "tools")])
    assert _payload('{"source":"a","source":"b"}').reason
    assert _payload(json.dumps(edit(7) | {"other": 1}), base_source=STARTER).reason


def test_batch_deduplicates_preserving_original_index_and_first_verification():
    calls = []

    def judge(sources):
        calls.append(sources)
        return [(False, 1, "near"), (True, 0.99, "confirmed"), (True, 1, "later")]

    rows = [edit(1), {}, edit(7), {"source": GOOD}, edit(2), {"source": "melee"}, edit(7) | {"source": GOOD}]
    result = evaluate_patch_candidates(STARTER, rows, judge_batch=judge, judge_one=lambda _: pytest.fail())
    assert len(calls) == 1 and len(calls[0]) == 3
    assert result.verified and result.best_source == GOOD.encode() and result.winning_index == 2
    assert result.detail == "confirmed" and result.best_ratio == 0.99
    assert (result.evaluated, result.valid_candidates, result.rejected_patches) == (3, 4, 3)


def test_fallback_tie_no_valid_and_incomplete_batch():
    rows = [edit(2), edit(3), edit(4)]
    ratios = iter([0.4, 0.7, 0.7])
    result = evaluate_patch_candidates(STARTER, rows, judge_one=lambda _: (False, next(ratios), ""))
    assert result.winning_index == 1 and result.best_ratio == 0.7 and not result.verified
    empty = evaluate_patch_candidates("", rows, judge_batch=lambda _: pytest.fail())
    assert empty.evaluated == 0 and empty.best_source is None and empty.rejected_patches == 3
    with pytest.raises(ValueError, match="verdict"):
        evaluate_patch_candidates(STARTER, rows, judge_batch=lambda _: [])


@pytest.mark.parametrize("n", [0, 17, True, 1.5])
def test_sampling_limits(n):
    with pytest.raises(ValueError):
        LocalModelConfig.preset("ollama", n_candidates=n)


def test_multi_worker_uses_winning_edit_and_charges_all_tokens():
    texts = ["bad", json.dumps(edit(1)), json.dumps(edit(7)), json.dumps(edit(7))]
    data = dict(choices=[{"message": {"content": t}} for t in texts], usage={"completion_tokens": 85})
    files = {"dossier.md": "# f", "check.py": "", "lean_context.h": ""}

    def judge(sources):
        assert len(sources) == 2
        return [(source == GOOD.encode(), 0.5, "") for source in sources]

    with mock_server(Answer(json.dumps(data).encode())) as mock:
        worker = make_local_worker(mock.config(n_candidates=4), judge_batch=judge)
        with WorkerSandbox(files, STARTER, key="patch-worker") as sandbox:
            turn = worker(TASK, WorkerRequest(sandbox, 1, 400, 0.1))
            assert sandbox.read_submission() == GOOD.encode()
        assert turn.output_tokens == 85
        assert mock.asked[0]["n"] == 4 and mock.asked[0]["max_tokens"] == 100


def test_threshold_and_schema():
    assert should_record(0.0, 0.05, False) and not should_record(0.0, 0.049, False)
    assert should_record(0.9, 0.1, True)
    row = TrajectoryRecord(**FIELDS)
    assert "-int f() { return 0; }\n+int f() { return 7; }\n" in row.unified_patch
    for bad in (dict(schema="unknown"), dict(unified_patch="invented"), dict(verified=1)):
        with pytest.raises(ValueError):
            TrajectoryRecord.from_json(row.to_json() | bad)


def test_recheck_gates_before_every_append(work):
    output = work / "rows.jsonl"
    recorder = TrajectoryRecorder(output, workspace=work)
    row = TrajectoryRecord(**FIELDS)
    assert recorder.record(row)
    before = output.read_bytes()
    with plant_run():
        assert not recorder.record(row)
    for payload in ('{"cleanroom_eval_only":true}', "null", "{", '{"cleanroom_eval_only":"false"}'):
        (work / "project.json").write_text(payload)
        assert not recorder.record(row)
    assert output.read_bytes() == before


def test_locked_json_lines(work):
    output = work / "data" / "rows.jsonl"
    (work / "project.json").write_text("{}")
    recorder = TrajectoryRecorder(output, workspace=work)
    with ThreadPoolExecutor(4) as pool:
        assert all(pool.map(lambda i: recorder.record(**(FIELDS | dict(code_bytes=i))), range(1, 13)))
    rows = [TrajectoryRecord.from_json(json.loads(line)) for line in output.read_bytes().splitlines()]
    assert sorted(row.code_bytes for row in rows) == list(range(1, 13))


def test_parent_project_and_marked_inputs(work):
    from core.schema import load_project
    from tests.test_schema import project_json

    manifest = work / "project.json"
    child = work / ".work"
    child.mkdir()
    recorder = TrajectoryRecorder(child / "rows", workspace=child)
    project = project_json("libs")
    manifest.write_text(json.dumps(project | dict(cleanroom_eval_only=True)))
    assert load_project(manifest).cleanroom_eval_only
    assert not recorder.record(**FIELDS)
    manifest.write_text(json.dumps(project))
    assert recorder.record(**FIELDS)
    (work / "libs").mkdir()
    (work / "libs/CLEANROOM.md").touch()
    assert not recorder.record(**FIELDS)


@pytest.mark.parametrize("field", ["source_before", "source_after"])
@pytest.mark.parametrize("bad", ["__asm { nop }", "#pragma pack(1)", '#pragma optimize("", off)',
                                 '#include "../secret.h"', '.incbin "data"'])
def test_trajectory_source_guards(work, field, bad):
    recorder = TrajectoryRecorder(work / "rows", workspace=work)
    assert not recorder.record(**(FIELDS | {field: bad + "\n" + GOOD}))
    assert not recorder.output_path.exists()


def test_marked_path_spellings(work):
    child = work / "sub"
    child.mkdir()
    marked = work / "Clean Room"
    marked.mkdir()
    (marked / "CLEANROOM.md").touch()
    recorder = TrajectoryRecorder(work / "rows", workspace=child)
    file = (marked / "f.c").as_posix()
    for path in (file, "../Clean Room/f.c", "//?/" + file, ("//?/" + file).replace("/", "\\")):
        for quote in ("'", '"'):
            assert not recorder.record(**(FIELDS | dict(target_asm=quote + path + quote)))
    (work / "marked").mkdir()
    (work / "marked/CLEANROOM.md").touch()
    assert not recorder.record(**(FIELDS | dict(target_asm="../marked/f.c")))
    for name in ("marked/f.c", work.drive + "marked/f.c"):
        local = TrajectoryRecorder(work / "rows", workspace=work)
        assert not local.record(**(FIELDS | dict(target_asm=name)))
    assert not recorder.record(**(FIELDS | dict(lean_context='#include "External/melee/x.h"')))


@pytest.mark.plant
def test_nested_plant_scope(monkeypatch):
    import os
    from core.run_scope import TEMP_SCOPE, COMPILER_TIMEOUT, is_plant_run
    from core.worker import patch_trajectories_plants as plants

    def scoped():
        assert is_plant_run() and os.environ[TEMP_SCOPE] and os.environ[COMPILER_TIMEOUT]
        return True

    monkeypatch.setattr(plants, "msvc_control", scoped)
    monkeypatch.setattr(plants, "_http_controls", lambda: {})
    for nested in (False, True):
        if nested:
            with plant_run():
                report = run_patch_trajectory_plants()
                assert is_plant_run()
        else:
            report = run_patch_trajectory_plants()
        assert report.passed and report.rejected == 23 and report.controls == 2, report


def test_policy_and_direct_call():
    from core.worker.policy import SourcePolicy
    from core.worker.patch_mode import make_batch_compiler_judge

    policy = SourcePolicy(strict_pragmas=True, review_lint=True)
    judge = make_batch_compiler_judge(None, None, policy=policy)
    for bad in ("#pragma pack(1)\n", "// MSVC6 quirk\n", '#include "../secret.h"\n'):
        result = evaluate_patch_candidates(STARTER, [{"source": bad + GOOD}], policy=policy,
                                           judge_batch=lambda _: pytest.fail())
        assert result.rejected_patches == 1
        with pytest.raises((ValueError, OSError)):
            judge([STARTER.encode(), (bad + GOOD).encode()])


@pytest.mark.plant
def test_standalone_object_audit():
    from core.worker.patch_mode import make_batch_compiler_judge
    from matching.doctor.doctor_fixtures import goal_of, msvc

    with plant_run():
        backend = msvc()
        judge = make_batch_compiler_judge(goal_of(backend.compile_one(GOOD), "f"), backend)
        for extra in ("int extra = 1;", "int helper() { return 2; }"):
            result = evaluate_patch_candidates(STARTER, [{"source": GOOD + extra}], judge_batch=judge)
            assert not result.verified and result.evaluated == 1
            assert ("helper" if "helper" in extra else "extra") in result.detail.lower()


def test_header_only_survives_policy_rejected_sibling():
    from core.worker.local import CompletionRunner, Reply
    from core.worker.policy import SourcePolicy
    from core.headers.header_plants import request

    header = request("field", "unsigned int field_0x10", "0x10", "Item")
    runner = CompletionRunner(None, 1, lambda _: pytest.fail(), SourcePolicy(strict_pragmas=True))
    reply = Reply(json.dumps({"source": "#pragma pack(1)\n" + GOOD}), 1,
                  alternatives=(json.dumps({"header_request": header.to_json()}),))
    selected = runner._select(reply, STARTER)
    assert selected.header == header and not selected.reason and not selected.source


@pytest.mark.parametrize("prefix", [r"\\host\share", r"\\?\UNC\host\share", "//?/UNC/host/share"])
def test_unc_marker_check_without_network(monkeypatch, prefix):
    from pathlib import Path
    from core.worker import local

    seen = []
    monkeypatch.setattr(local, "assert_clean_room_path", seen.append)
    local.refuse_clean_room_text(f'"{prefix}/Clean Room/f.c"')
    assert Path("//host/share/Clean Room/f.c") in seen


def test_orch_loop_trajectory_hook_and_tamper_suppression(tmp_path):
    from types import SimpleNamespace
    from core.wave.orch_loop import match_function
    from core.wave.orch_types import FunctionTask, Hooks, OrchSettings, Prepared
    from core.wave.trajectory_hook import make_transition_hook
    from core.worker.sandbox import CheckResult, WorkerTurn

    log = tmp_path / "traj.jsonl"
    spec = SimpleNamespace(
        arch="x86_64", compiler="msvc14.4x_x64", lean_context="struct S { int x; };\n",
        builds=(SimpleNamespace(job=SimpleNamespace(
            flags=("/O2",), target=SimpleNamespace(arch="x86_64", raw_bytes=b"\xc3" * 8),
            toolchain=SimpleNamespace(compiler_id="msvc14.4x_x64"),
        )),),
        listing=lambda: "0000000140001000  ret\n",
    )
    hook = make_transition_hook({"f": spec}, log, tmp_path)
    task = FunctionTask("f", code_bytes=8)
    prep = Prepared(STARTER, "dossier", spec.lean_context, "raise SystemExit(0)")

    def check(_, data: bytes) -> CheckResult:
        if data.strip() == GOOD.encode().strip():
            return CheckResult(1.0, verified=True, builds=("b1",), detail="match")
        return CheckResult(0.5, detail="diff")

    def good_worker(_, req) -> WorkerTurn:
        req.sandbox.write_work(GOOD)
        return WorkerTurn(42)

    out = match_function(task, prep, Hooks(lambda _: prep, check, worker=good_worker, on_transition=hook),
                         OrchSettings(), workspace=tmp_path)
    assert out.entry.outcome == "MATCHED_6C"
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1 and rows[0]["verified"] is True and rows[0]["closed_by"] == "worker"

    # Tampered session must flush zero transitions even if turn 1 improved before turn 2 tampered
    tamper_log = tmp_path / "tamper.jsonl"
    tamper_hook = make_transition_hook({"f": spec}, tamper_log, tmp_path)

    def bad_worker(_, req) -> WorkerTurn:
        if req.attempt == 1:
            req.sandbox.write_work("int f(int x) { return x + 2; }\n")
            return WorkerTurn(10)
        (req.sandbox.root / "extra.c").write_text("tampered", encoding="utf-8")
        return WorkerTurn(10)

    def mid_check(_, data: bytes) -> CheckResult:
        return CheckResult(0.75 if b"+ 2" in data else 0.5, detail="diff")

    tampered = match_function(task, prep, Hooks(lambda _: prep, mid_check, worker=bad_worker, on_transition=tamper_hook),
                              OrchSettings(), workspace=tmp_path)
    assert tampered.entry.outcome == "TAMPER"
    assert not tamper_log.exists()


def test_campaign_and_wave_worker_cli_flags():
    import argparse
    from core.campaign.cli import add_campaign_command
    from core.wave.cli import add_wave_command
    from core.wave.worker_cli import validate_worker_args

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    add_campaign_command(sub)
    add_wave_command(sub)
    args = parser.parse_args([
        "campaign", "--proven-tu", "tu.json", "--project", "p.json",
        "--worker-command", "C:/Python/python.exe", "--worker-arg", "bridge.py",
        "--trajectory-log", "out.jsonl",
    ])
    validate_worker_args(args, parser)
    assert args.worker_arg == ["bridge.py"] and args.trajectory_log.name == "out.jsonl"
    bad = parser.parse_args([
        "campaign", "--proven-tu", "tu.json", "--project", "p.json",
        "--local-provider", "llama-server", "--local-model", "m",
        "--worker-command", "C:/Python/python.exe",
    ])
    with pytest.raises(SystemExit):
        validate_worker_args(bad, parser)
