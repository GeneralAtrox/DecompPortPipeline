"""Opt-in wave bridge to the Mode C behavioral oracle (`--enable-mode-c`).

Reads per-function Mode C job contracts from `--mode-c-jobs` or `<workspace>/mode_c_jobs.json`.
Hidden vector seeds stay strictly host-side and are never written into `Prepared.sealed_files()`.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from core.cleanroom import assert_clean_room_path
from core.stamp import short_temp_dir
from core.wave.orch_types import FunctionTask
from modes.mode_c.cli import run_job
from modes.mode_c.oracle import CandidateError, OracleError

DEFAULT_JOBS = "mode_c_jobs.json"


def load_mode_c_hook(
    workspace: Path, jobs_path: Path | None = None
) -> Callable[[FunctionTask, bytes], Mapping[str, Any] | None]:
    """Build an opt-in Mode C fallback hook for `Orchestrator`. Raises ValueError if unreadable."""
    path = assert_clean_room_path(jobs_path if jobs_path is not None else workspace / DEFAULT_JOBS)
    if not path.is_file():
        raise ValueError(f"--enable-mode-c requires a Mode C jobs file at {path}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path} must map function IDs to Mode C job specs")
    base = path.parent

    def evaluate(task: FunctionTask, source: bytes) -> Mapping[str, Any] | None:
        spec = raw.get(task.fn_id)
        if not isinstance(spec, dict):
            return None
        with short_temp_dir("wave-mode-c") as folder:
            src_file = folder / "candidate.cpp"
            src_file.write_bytes(source)
            job = dict(spec)
            job["source"] = str(src_file)
            if "target" in job and not Path(job["target"]).is_absolute():
                job["target"] = str((base / job["target"]).resolve())
            try:
                return run_job(job, base)
            except (OSError, KeyError, TypeError, ValueError, OracleError, CandidateError):
                return None

    return evaluate
