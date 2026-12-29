"""Append only clean, improving worker transitions to a locked JSONL dataset."""
from __future__ import annotations

import difflib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from core import run_scope
from core.cleanroom import assert_clean_room_path
from core.codec import Record, require
from core.filelock import FileLock, lock_path_for, read_json
from core.worker.patch_mode import check_candidate_text
from core.schema import load_project
from core.worker.policy import SourcePolicy, policy_refusal
from core.worker.sandbox_guard import source_escape
from matching.variant_compile import check_source

TRAJECTORY_SCHEMA = "dp-trajectory/1"


def is_plant_run() -> bool:
    """Older run_scope versions set both variables, preserving any pre-existing values."""
    detector = getattr(run_scope, "is_plant_run", None)
    if detector is not None:
        return detector()
    scope = os.environ.get(run_scope.TEMP_SCOPE, "")
    return scope.startswith("plants:") or bool(scope and os.environ.get(run_scope.COMPILER_TIMEOUT))


def should_record(ratio_before: float, ratio_after: float, verified: bool, *, min_gain: float = 0.05) -> bool:
    return verified or ratio_after - ratio_before >= min_gain


def _patch(before: str, after: str) -> str:
    lines = difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                 fromfile="a/work.cpp", tofile="b/work.cpp")
    return "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
                   for line in lines)


@dataclass(frozen=True)
class TrajectoryRecord(Record):
    arch: str
    compiler_id: str
    flags: tuple[str, ...]
    code_bytes: int
    lean_context: str
    target_asm: str
    source_before: str
    verify_diff_before: str
    ratio_before: float
    mismatch_class: str
    source_after: str
    ratio_after: float
    verified: bool
    closed_by: str
    unified_patch: str = ""
    schema: str = TRAJECTORY_SCHEMA

    def __post_init__(self) -> None:
        require(self.schema == TRAJECTORY_SCHEMA, "unknown trajectory schema")
        require(0 <= self.ratio_before <= 1 and 0 <= self.ratio_after <= 1, "invalid ratio")
        require(type(self.verified) is bool, "expected boolean verdict")
        patch = _patch(self.source_before, self.source_after)
        require(not self.unified_patch or self.unified_patch == patch, "patch differs from sources")
        object.__setattr__(self, "unified_patch", patch)


class TrajectoryRecorder:
    def __init__(self, output_path: Path, *, workspace: Path, cleanroom_eval_only: bool = False):
        self.output_path = Path(output_path)
        self.workspace = Path(workspace)
        self.cleanroom_eval_only = cleanroom_eval_only

    def record(self, record: TrajectoryRecord | None = None, **fields: object) -> bool:
        """Accept a record or its fields. Never read project metadata through a forbidden path."""
        if is_plant_run() or self.cleanroom_eval_only:
            return False
        try:
            workspace = assert_clean_room_path(self.workspace)
            output = assert_clean_room_path(self.output_path)
            for parent in (workspace, *workspace.parents):
                manifest = assert_clean_room_path(parent / "project.json")
                project = read_json(manifest, default={})
                if not isinstance(project, dict) or project.get("cleanroom_eval_only", False) is not False:
                    return False
                if "schema" in project:
                    load_project(manifest)  # checks every local input relative to this manifest
            if record is not None:
                if fields or not isinstance(record, TrajectoryRecord):
                    return False
                fields = record.to_json()
            row = TrajectoryRecord.from_json(fields)
            for text in (row.arch, row.compiler_id, *row.flags, row.lean_context, row.target_asm,
                         row.source_before, row.verify_diff_before, row.mismatch_class,
                         row.source_after, row.unified_patch, row.closed_by):
                check_candidate_text(text, workspace)
            if not should_record(row.ratio_before, row.ratio_after, row.verified):
                return False
            check_source(row.lean_context)
            for source in (row.source_before, row.source_after):
                check_source(source)
                data = source.encode()
                if source_escape(data) or policy_refusal(data, SourcePolicy(strict_pragmas=True)):
                    return False
            line = json.dumps(row.to_json(), ensure_ascii=False, allow_nan=False) + "\n"
            with FileLock(assert_clean_room_path(lock_path_for(output))):
                with output.open("ab") as stream:
                    stream.write(line.encode())
            return True
        except (OSError, ValueError, TypeError, RecursionError):
            return False
