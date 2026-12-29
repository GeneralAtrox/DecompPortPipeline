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
