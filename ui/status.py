"""One snapshot of a workspace: its stages, the wave ledger, header requests and the host's RAM.

It only reads, and works at any stage of a workspace. Matched sources are not hashed here; that is
`dp.py audit`.
"""
from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from core.codec import Record
from core.config import load_config
from core.workspace_facts import MODES, WorkspaceFacts, read_facts, rows, table

REPO = Path(__file__).resolve().parents[1]
SUBTIERS = ("6A", "6B", "6C", "6D")
_GIB = 1 << 30


@dataclass(frozen=True)
class RamStatus(Record):
    used_pct: float
    brake_pct: float
    used_gib: float
    total_gib: float

    @property
    def is_braked(self) -> bool:
        return self.used_pct >= self.brake_pct


@dataclass(frozen=True)
class RequestRow(Record):
    request_id: str
    status: str
    kind: str
    target_type: str
    function: str
    change: str
    is_padding: bool = False  # dummies that only count what is missing: for a person to solve
    reason: str = ""


@dataclass(frozen=True)
class WorkspaceStatus(Record):
    """`modes` counts every known function, tried or not. `subtiers` says how many of the `tried`
    functions each one closed."""

    project: str
    primary_build: str
    default_mode: str
    generated_utc: str
    ram: RamStatus
    artifacts: dict[str, str] = field(default_factory=dict)
    ingest: dict[str, int] = field(default_factory=dict)
    symbols: dict[str, int] = field(default_factory=dict)
    claims_by_stream: dict[str, int] = field(default_factory=dict)
    header_wave: str = ""
    headers: dict[str, int] = field(default_factory=dict)
    known: int = 0
    tried: int = 0
    matched: int = 0
    modes: dict[str, dict[str, int]] = field(default_factory=dict)
    subtiers: dict[str, int] = field(default_factory=dict)
    outcomes: dict[str, int] = field(default_factory=dict)
    output_tokens: int = 0
    request_counts: dict[str, int] = field(default_factory=dict)
    requests: tuple[RequestRow, ...] = ()
    warnings: tuple[str, ...] = ()

    @property
    def tampered(self) -> int:
        return self.outcomes.get("TAMPER", 0)

    @property
    def retries(self) -> int:
        return self.outcomes.get("RETRY", 0)

    @property
    def queued(self) -> tuple[RequestRow, ...]:
        return tuple(row for row in self.requests if row.status in ("queued", "staged"))


def share(part: int, whole: int) -> float:
    return part / whole if whole else 0.0


def host_ram() -> RamStatus:
    memory = psutil.virtual_memory()
    brake = load_config(REPO / "config.json").ram_brake_pct
    used = memory.total - memory.available  # what `percent` is made from
    return RamStatus(memory.percent, float(brake), round(used / _GIB, 1), round(memory.total / _GIB, 1))


def collect_status(
    workspace: str | os.PathLike[str], *, ram: RamStatus | None = None
) -> WorkspaceStatus:
    """`workspace` is its folder or its `project.json`. Raises only for a clean-room violation."""
    return status_of(read_facts(workspace), ram or host_ram())


def status_of(facts: WorkspaceFacts, ram: RamStatus) -> WorkspaceStatus:
    entries, project = facts.ledger.functions, facts.project
    known = {str(row.get("symbol_id")) for row in rows(facts.documents.get("clusters"), "clusters")}
    modes = {mode: {"known": 0, "tried": 0, "matched": 0} for mode in MODES}
    for name in known | set(entries):
        entry = entries.get(name)
        counts = modes[facts.placement(name, entry).mode]
        counts["known"] += 1
        counts["tried"] += entry is not None
        counts["matched"] += entry is not None and entry.is_match
    outcomes = Counter(entry.outcome for entry in entries.values())
    subtiers = {tier: outcomes[f"MATCHED_{tier}"] for tier in SUBTIERS}
    ingest, symbols = facts.documents.get("ingest"), facts.documents.get("symbols")
    headers = facts.documents.get("headers", {})
    binaries = rows(ingest, "binaries")
    provenance = facts.documents.get("provenance")
    warnings = [
        f"{name} is {state}" for name, state in facts.states.items() if state.startswith("damaged")
    ]
    if project is None and facts.states["project"] == "absent":
        warnings.append("there is no project.json")
    return WorkspaceStatus(
        project=facts.name,
        primary_build=project.primary_build if project else "",
        default_mode=project.default_mode if project else MODES[0],
        generated_utc=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        ram=ram,
        artifacts={name: state.partition(":")[0] for name, state in facts.states.items()},
        ingest={
            "binaries": len(binaries),
            "units": sum(len(table(binary, "units")) for binary in binaries),
            "compiler_gaps": len(rows(ingest, "gaps")),
        },
        symbols={
            "names": sum(len(rows(build, "names")) for build in table(symbols, "builds").values()),
            "claims": len(rows(provenance, "claims")),
            "conflicts": len(rows(provenance, "conflicts")),
        },
        claims_by_stream=_counts(table(symbols, "claims_by_stream")),
        header_wave=str(headers.get("wave_id") or ""),
        headers={
            "headers": _number(headers.get("header_count")),
            "pch": len(rows(headers, "pch")),
            "skipped": len(rows(headers, "skipped")),
        },
        known=len(known | set(entries)),
        tried=len(entries),
        matched=sum(entry.is_match for entry in entries.values()),
        modes=modes,
        subtiers=subtiers,
        outcomes=dict(sorted(outcomes.items())),
        output_tokens=sum(entry.output_tokens for entry in entries.values()),
        request_counts=dict(sorted(Counter(item.status for item in facts.requests).items())),
        requests=request_rows(facts),
        warnings=tuple(warnings),
    )


def _number(value: Any) -> int:
    return value if type(value) is int else 0


def _counts(found: dict) -> dict[str, int]:
    return {str(name): _number(count) for name, count in found.items()}


def request_rows(facts: WorkspaceFacts) -> tuple[RequestRow, ...]:
    return tuple(
        RequestRow(
            item.request.request_id, item.status, item.request.kind, item.request.target_type,
            item.request.function, item.request.proposed_c_decl, item.request.synthetic_pad,
            item.reason,
        )
        for item in facts.requests
    )  # fmt: skip


def ledger_rows(facts: WorkspaceFacts) -> dict[str, dict[str, Any]]:
    """The ledger with each function's mode, unit and blockers."""
    found = {}
    for name, entry in sorted(facts.ledger.functions.items()):
        placed = facts.placement(name, entry)
        found[name] = entry.to_json() | {
            "mode": placed.mode, "unit": placed.unit, "blockers": list(placed.blockers),
        }  # fmt: skip
    return found
