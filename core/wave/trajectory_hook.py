"""Wire TrajectoryRecorder into wave_hooks without coupling the orchestrator to datasets."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from core.wave.orch_types import FunctionTask
from core.worker.sandbox import CheckResult
from core.worker.trajectories import TrajectoryRecorder, should_record

if TYPE_CHECKING:
    from core.wave.project import FunctionSpec


def make_transition_hook(
    specs: Mapping[str, FunctionSpec],
    output_path: Path,
    workspace: Path,
):
    """Return a Hooks.on_transition callback that records clean improving transitions."""
    recorder = TrajectoryRecorder(output_path, workspace=workspace)

    def on_transition(
        task: FunctionTask,
        before_source: bytes,
        before_check: CheckResult,
        after_source: bytes,
        after_check: CheckResult,
        closed_by: str,
    ) -> None:
        if not after_check.is_complete or after_check.lint_rejected:
            return
        if before_source == after_source:
            return
        if not should_record(before_check.match_ratio, after_check.match_ratio, after_check.verified):
            return
        spec = specs.get(task.fn_id)
        if spec is None or not spec.builds:
            return
        first = spec.builds[0]
        recorder.record(
            arch=spec.arch or first.job.target.arch,
            compiler_id=spec.compiler or first.job.toolchain.compiler_id,
            flags=tuple(first.job.flags),
            code_bytes=task.code_bytes or len(first.job.target.raw_bytes),
            lean_context=spec.lean_context,
            target_asm=spec.listing(),
            source_before=before_source.decode("utf-8", "replace"),
            verify_diff_before=before_check.detail,
            ratio_before=before_check.match_ratio,
            mismatch_class=str(before_check.mismatch_class or ""),
            source_after=after_source.decode("utf-8", "replace"),
            ratio_after=after_check.match_ratio,
            verified=after_check.verified,
            closed_by=closed_by,
        )

    return on_transition
