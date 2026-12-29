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
from core.worker.sandbox import CheckResult, SessionLimits, WorkerRequest, WorkerTurn
from core.schema import HeaderChangeRequest
from core.worker.policy import STRICT, SourcePolicy
from matching.mismatch import MismatchClass

LEDGER_SCHEMA = "wave-ledger/1"
Outcome = Literal[
    "MATCHED_6A", "MATCHED_6B", "MATCHED_6C", "MATCHED_6D", "HEADER_REQUEST", "TAMPER",
    "UNMATCHED", "MODE_B_CAPPED", "MODE_C_ACCEPTED", "RETRY",
]  # fmt: skip


@dataclass(frozen=True)
class FunctionTask:
    """`twin_builds` are proven Class I: identical to a build that `check` compiles. A `mode_cap`
    of Mode B or C marks a compiler gap, on which no model tokens are spent.

    `missing_builds` are target builds that need a compile of their own, and whose compiler is not
    on this machine. Nothing can be said of those, so the function can't end as a match."""

    fn_id: str
    callees: tuple[str, ...] = ()
    twin_builds: tuple[str, ...] = ()
    mode_cap: str | None = None
    unit: str = ""
    missing_builds: tuple[str, ...] = ()
    policy: SourcePolicy = STRICT  # what its source may hold
    header_wave_id: str = ""  # the content of the headers that it is compiled against
    technique_stamp: str = "6c/1"
    prepare_rank: int | None = field(default=None, compare=False)  # scheduling only
    code_bytes: int = 0
    limits_override: SessionLimits | None = None

    @property
    def is_capped(self) -> bool:
        return self.mode_cap in ("mode_b", "mode_c") or bool(self.missing_builds)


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
    """A source that a host tool made, with what the verifier said of it. If all that it lacks are
    `padding` declarations before a symbol, `request` asks for them; the source has none itself."""

    source: bytes
    check: CheckResult
    closed_by: str = ""
    padding: int = 0
    request: HeaderChangeRequest | None = None


@dataclass(frozen=True)
class Hooks:
    prepare: Callable[[FunctionTask], Prepared]
    check: Callable[[FunctionTask, bytes], CheckResult]  # must not record verdicts itself
    # 6B: deterministic compiler probes of a source that does not match yet
    probe: Callable[[FunctionTask, bytes, CheckResult], Candidate | None] | None = None
    worker: Callable[[FunctionTask, WorkerRequest], WorkerTurn] | None = None  # 6C
    # 6D: doctor, permuter and tie-break solver
    subtier_6d: Callable[[FunctionTask, bytes, CheckResult], Candidate | None] | None = None
    # one round of the doctor for a near miss, before a worker is paid for it
    doctor: Callable[[FunctionTask, bytes, CheckResult], Candidate | None] | None = None
    # each build's key in the verdict memo for a source, found without compiling it
    verdict_keys: Callable[[FunctionTask, bytes], Mapping[str, str]] | None = None
    # those of an empty source, without reading every header again for each function. They hold only
    # once `confirm_headers`, at the end of the wave, has read them all and raised nothing
    scope_keys: Callable[[FunctionTask], Mapping[str, str]] | None = None
    confirm_headers: Callable[[], None] | None = None
    # Opt-in Mode C behavioral fallback; strictly quarantined from exact-match verdicts
    mode_c: Callable[[FunctionTask, bytes], Mapping[str, object] | None] | None = None
    # Optional clean-room trajectory observer for improving 6B/6C/6D transitions
    on_transition: Callable[[FunctionTask, bytes, CheckResult, bytes, CheckResult, str], None] | None = None


@dataclass(frozen=True)
class OrchSettings:
    limits: SessionLimits = field(default_factory=SessionLimits)
    fast_track_ratio: float = 0.92
    doctor_ratio: float = 0.75
    ram_brake_pct: int = 85
    rate_limit_retries: int = 5
    backoff_base_s: float = 1.0
    backoff_cap_s: float = 60.0
    temp_root: str | None = None
    matched_dir: str | None = None  # `.work/wave/matched` of the workspace if None
    reasoning_threshold_bytes: int = 800
    reasoning_output_token_cap: int = 24000

    @classmethod
    def from_config(cls, config: PipelineConfig) -> OrchSettings:
        limits = SessionLimits(
            config.max_stalled_attempts, config.output_token_cap,
            max_attempts=config.max_attempts, min_ratio_delta=config.min_ratio_delta,
        )  # fmt: skip
        return cls(limits, ram_brake_pct=config.ram_brake_pct, temp_root=config.short_tmp_root)


@dataclass(frozen=True)
class LedgerEntry(Record):
    """A match names its source, that file's hash, what closed it, and each build's verdict key.
    `padding_count` is how many declarations are missing where a request asks for them. `RETRY` is
    only what a wave says of an earlier match that the host failed to check: it replaces nothing.

    `header_wave_id` stands for the content of the headers that a match was verified with, as
    `Types.header_id` does; it is empty in entries from before it was written down. The `allow_*`
    are the function's `SourcePolicy`: what the source might have had, not what it has."""

    outcome: Outcome
    match_ratio: float = 0.0
    closed_builds: tuple[str, ...] = ()
    attempts: int = 0  # worker turns
    output_tokens: int = 0
    reason: str = ""
    closed_by: str = ""
    matched_source_path: str = ""  # from the workspace, or a full path outside it
    source_sha256: str = ""
    verdict_keys: dict[str, str] = field(default_factory=dict)
    padding_count: int = 0
    header_wave_id: str = ""
    allow_asm: bool = False
    allow_tuning: bool = False
    allow_tu_local_inline: bool = False
    strict_pragmas: bool = False
    review_lint: bool = False
    mismatch_class: MismatchClass | None = None
    sem_excess: int = 0

    @property
    def is_match(self) -> bool:
        return self.outcome.startswith("MATCHED")


@dataclass(frozen=True)
class WaveLedger(Record):
    schema: Literal["wave-ledger/1"] = LEDGER_SCHEMA
    functions: dict[str, LedgerEntry] = field(default_factory=dict)


@dataclass(frozen=True)
class WaveReport:
    """`stopped` says why functions were left out, which then have no entry. The entries of those
    `reused` from an earlier wave show what this wave spent on them, which is nothing."""

    order: tuple[str, ...]
    entries: Mapping[str, LedgerEntry]
    stopped: Literal["ram_brake", "rate_limit"] | None = None
    reused: tuple[str, ...] = ()
