"""What the orchestrator is given, the hooks it calls and what it writes down.

The hooks keep it apart from the matching tools. `prepare` runs on the prefetch thread while the
other hooks run on the caller's, so they have to be safe beside each other.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Literal

from core.codec import Record
from core.config import PipelineConfig
from core.sandbox import CheckResult, SessionLimits, WorkerRequest, WorkerTurn

LEDGER_SCHEMA = "wave-ledger/1"
Outcome = Literal[
    "MATCHED_6A", "MATCHED_6B", "MATCHED_6C", "MATCHED_6D", "HEADER_REQUEST", "TAMPER",
    "UNMATCHED", "MODE_B_CAPPED",
]  # fmt: skip


@dataclass(frozen=True)
class FunctionTask:
    """`twin_builds` are proven Class I: identical to a build that `check` compiles. A `mode_cap`
    of `mode_b` marks a compiler gap, on which no model tokens are spent."""

    fn_id: str
    callees: tuple[str, ...] = ()
    twin_builds: tuple[str, ...] = ()
    mode_cap: str | None = None
    unit: str = ""


@dataclass(frozen=True)
class Prepared:
    """What Stage 4 has ready for one function."""

    starter: str
    dossier: str
    lean_context: str
    check_script: str
    support: Mapping[str, str] = field(default_factory=dict)  # further read-only files

    def sealed_files(self) -> dict[str, str]:
        core = {
            "check.py": self.check_script,
            "lean_context.h": self.lean_context,
            "dossier.md": self.dossier,
        }
        if clash := sorted(set(core) & set(self.support)):
            raise ValueError(f"support files may not replace {', '.join(clash)}")
        return core | dict(self.support)


@dataclass(frozen=True)
class Candidate:
    """A source that a host tool made, with what the verifier said of it."""

    source: bytes
    check: CheckResult


@dataclass(frozen=True)
class Hooks:
    prepare: Callable[[FunctionTask], Prepared]
    check: Callable[[FunctionTask, bytes], CheckResult]  # must not record verdicts itself
    # 6B: deterministic compiler probes of a source that does not match yet
    probe: Callable[[FunctionTask, bytes, CheckResult], Candidate | None] | None = None
    worker: Callable[[FunctionTask, WorkerRequest], WorkerTurn] | None = None  # 6C
    # 6D: doctor, permuter and tie-break solver
    subtier_6d: Callable[[FunctionTask, bytes, CheckResult], Candidate | None] | None = None


@dataclass(frozen=True)
class OrchSettings:
    limits: SessionLimits = field(default_factory=SessionLimits)
    fast_track_ratio: float = 0.92
    ram_brake_pct: int = 85
    rate_limit_retries: int = 5
    backoff_base_s: float = 1.0
    backoff_cap_s: float = 60.0
    temp_root: str | None = None

    @classmethod
    def from_config(cls, config: PipelineConfig) -> OrchSettings:
        limits = SessionLimits(config.max_stalled_attempts, config.output_token_cap)
        return cls(limits, ram_brake_pct=config.ram_brake_pct, temp_root=config.short_tmp_root)


@dataclass(frozen=True)
class LedgerEntry(Record):
    outcome: Outcome
    match_ratio: float = 0.0
    closed_builds: tuple[str, ...] = ()
    attempts: int = 0  # worker turns
    output_tokens: int = 0
    reason: str = ""


@dataclass(frozen=True)
class WaveLedger(Record):
    schema: Literal["wave-ledger/1"] = LEDGER_SCHEMA
    functions: dict[str, LedgerEntry] = field(default_factory=dict)


@dataclass(frozen=True)
class WaveReport:
    """`stopped` says why functions were left out, which then have no entry."""

    order: tuple[str, ...]
    entries: Mapping[str, LedgerEntry]
    stopped: Literal["ram_brake", "rate_limit"] | None = None
