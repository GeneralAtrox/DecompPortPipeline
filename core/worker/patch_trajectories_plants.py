"""Synthetic patch faults, local HTTP controls and an eight-way MSVC comparison."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

from core.cleanroom import MARKER
from core.run_scope import TEMP_SCOPE, own_key, plant_run
from core.stamp import short_temp_dir
from core.worker.local import _payload
from core.worker.local_http import chat_completion, chat_completion_choices
from core.worker.local_plants import GOOD, STARTER, Answer, HostCheck, mock_server, run_local_session, says
from core.worker.patch_mode import (
    PatchEdit, PatchError, apply_edits, evaluate_patch_candidates, make_batch_compiler_judge,
)
from core.worker.sandbox_exec import SandboxExec
from core.worker.trajectories import TRAJECTORY_SCHEMA, TrajectoryRecord, TrajectoryRecorder, is_plant_run
from matching.doctor.doctor_fixtures import goal_of, msvc
from symbols.plant_report import PlantReport, judge_plants

FIELDS = dict(arch="x86_32", compiler_id="msvc6.5", flags=("/O2",), code_bytes=6,
              lean_context="int f();", target_asm="mov eax, 7", source_before=STARTER,
              verify_diff_before="immediate differs", ratio_before=0.5, mismatch_class="constant",
              source_after=GOOD, ratio_after=1.0, verified=True, closed_by="worker")


def edit(value: int) -> dict:
    return {"edits": [{"find": "0", "replace": str(value)}]}


def _accepted(find: str, expected: str) -> bool:
    try:
        apply_edits("x + x", [PatchEdit(find, "y")])
    except PatchError as error:
        return str(error) != expected
    return True


def msvc_control() -> bool:
    backend = msvc()
    goal = goal_of(backend.compile_one(GOOD), "f")
    judge = make_batch_compiler_judge(goal, backend, batch_size=8)
    with patch.object(backend, "compile_one", wraps=backend.compile_one) as compile_one:
        outcome = evaluate_patch_candidates(STARTER, [edit(i) for i in range(1, 9)], judge_batch=judge)
    units = [call.args[0] for call in compile_one.call_args_list]
    return (outcome.verified and outcome.best_source == GOOD.encode() and outcome.winning_index == 6
            and outcome.evaluated == 8 and len(units) == 3 and units[0] == STARTER and units[2] == GOOD
            and all(f"_dp_v{i:03}" in units[1] for i in range(8)) and backend.invocations == 4)


def _http_controls() -> dict[str, bool]:
    choices = [{"message": {"content": str(i)}} for i in range(4)]
    many = Answer(json.dumps(dict(choices=choices, usage={"completion_tokens": 24})).encode())
    change = dict(request_id="field1", unit="u", function="f", kind="add_struct_field",
                  target_type="Item", proposed_c_decl="int count;", byte_offset="0x4",
                  evidence=[dict(build_id="B1", va="0x10", insn="load count")])
    request = edit(3) | {"header_request": change}
    with mock_server(many, says("one"), says(json.dumps(edit(7))), says(json.dumps(request), 100)) as mock:
        samples = chat_completion_choices(mock.config(), [], n=4)
        single = chat_completion(mock.config(), [])
        result = run_local_session(mock, HostCheck())
        header = run_local_session(mock, HostCheck())
        return {
            "four choices": samples == (["0", "1", "2", "3"], 24) and mock.asked[0].get("n") == 4,
            "single choice": single == ("one", 20) and "n" not in mock.asked[1],
            "compact worker edit": result.accepted,
            "header with edit": header.outcome == "HEADER_REQUEST" and bool(header.tried)
                                and header.header_request.request_id == "field1",
        }


def _record_checks(root: Path, faults: dict[str, bool], controls: dict[str, bool]) -> None:
    output = root / "out.jsonl"
    recorder = TrajectoryRecorder(output, workspace=root)
    with plant_run():
        faults["plant run"] = recorder.record(**FIELDS) or output.exists()
    if is_plant_run():
        # Exercise the real recorder without disabling the parent's process-wide guard.
        env = os.environ.copy()
        env.pop(TEMP_SCOPE, None)
        child = SandboxExec.run([sys.executable, "-m", __name__], env=env,
                               cwd=Path(__file__).resolve().parents[2], check=True,
                               capture_output=True, timeout=60)
        rejected, accepted = json.loads(child.stdout)
        faults.update(rejected)
        controls.update(accepted)
    else:
        _dataset_checks(root, faults, controls)


def _dataset_checks(root, faults, controls):
    output = root / "out.jsonl"
    recorder = TrajectoryRecorder(output, workspace=root)
    restricted = TrajectoryRecorder(output, workspace=root, cleanroom_eval_only=True)
    faults["evaluation only"] = restricted.record(**FIELDS)
    manifest = root / "project.json"
    manifest.write_text('{"cleanroom_eval_only":true}')
    faults["project evaluation only"] = recorder.record(**FIELDS)
    manifest.write_text("{}")
    marked = root / "marked"
    marked.mkdir()
    (marked / MARKER).touch()
    faults["marked workspace"] = TrajectoryRecorder(output, workspace=marked).record(**FIELDS)
    faults["marked output"] = TrajectoryRecorder(marked / "out", workspace=root).record(**FIELDS)
    for field in ("lean_context", "target_asm", "source_before", "verify_diff_before", "source_after",
                  "closed_by", "arch", "compiler_id", "mismatch_class"):
        faults[field] = recorder.record(**(FIELDS | {field: "External/melee/src/f.c"}))
    for source in ("int f(){ __asm { nop } }", '#pragma optimize("", off)\n' + GOOD):
        faults[source] = recorder.record(**(FIELDS | dict(source_after=source)))
    faults["regression"] = recorder.record(**(FIELDS | dict(verified=False, ratio_after=0.3)))
    faults["unexpected write"] = output.exists()
    ok = recorder.record(**FIELDS)
    lines = output.read_text(encoding="utf-8").splitlines() if ok else []
    data = json.loads(lines[0]) if lines else {}
    controls["trajectory round trip"] = (
        len(lines) == 1 and data["schema"] == TRAJECTORY_SCHEMA and data["unified_patch"]
        and TrajectoryRecord.from_json(data) == TrajectoryRecord(**FIELDS)
    )


def run_patch_trajectory_plants() -> PlantReport:
    faults = {"ambiguous": _accepted("x", "ambiguous target"), "missing": _accepted("y", "target not found")}
    for name, payload in {
        "extra key": {"edits": [{"find": "0", "replace": "7", "extra": 1}]},
        "mixed reply": edit(7) | {"source": GOOD},
        "forbidden edit": {"edits": [{"find": "0", "replace": "7 /* bw2modtools */"}]},
    }.items():
        faults[name] = not _payload(json.dumps(payload), base_source=STARTER).reason
    controls = _http_controls()
    with plant_run():
        controls["one MSVC batch with standalone confirmation"] = msvc_control()
    with short_temp_dir(own_key("patch-trajectories")) as root:
        _record_checks(root, faults, controls)
    return judge_plants(faults, controls)


if __name__ == "__main__":
    faults, controls = {}, {}
    with short_temp_dir(own_key("trajectory-control")) as root:
        _dataset_checks(root, faults, controls)
    print(json.dumps([faults, controls]))
