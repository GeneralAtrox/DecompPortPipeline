"""The pipeline's own settings, `config.json`."""
from __future__ import annotations

import os
from dataclasses import dataclass

from core.codec import Record, load_json_file, require
from core.schema import Mode
from core.short_root import DEFAULT_SHORT_ROOT, check_short_root

CONFIG_SCHEMA = "decompile-pipeline-config/1"
MAX_FILE_LINES = 400


@dataclass(frozen=True)
class PipelineConfig(Record):
    schema: str
    worker_limits: dict[str, int]
    ram_brake_pct: int
    worker_model: str
    planner_model: str
    max_stalled_attempts: int
    output_token_cap: int
    default_mode: Mode
    max_file_lines: int
    short_tmp_root: str = DEFAULT_SHORT_ROOT
    max_attempts: int = 5
    min_ratio_delta: float = 0.01

    def __post_init__(self) -> None:
        require(self.schema == CONFIG_SCHEMA, f"schema must be {CONFIG_SCHEMA!r}")
        require(bool(self.worker_limits), "worker_limits is empty")
        for name, limit in self.worker_limits.items():
            require(limit >= 1, f"worker_limits.{name} must be >= 1")
        require(1 <= self.ram_brake_pct <= 100, "ram_brake_pct must be within 1..100")
        require(bool(self.worker_model and self.planner_model), "a model name is empty")
        require(self.max_stalled_attempts >= 1, "max_stalled_attempts must be >= 1")
        require(self.output_token_cap >= 1, "output_token_cap must be >= 1")
        require(self.max_attempts >= 1, "max_attempts must be >= 1")
        require(0.0 <= self.min_ratio_delta < 1.0, "min_ratio_delta must be within 0..1")
        require(
            1 <= self.max_file_lines <= MAX_FILE_LINES,
            f"max_file_lines must be within 1..{MAX_FILE_LINES}",
        )
        check_short_root(self.short_tmp_root)


def load_config(path: str | os.PathLike[str]) -> PipelineConfig:
    return PipelineConfig.from_json(load_json_file(path), "config")
