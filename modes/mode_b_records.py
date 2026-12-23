"""Where a workspace keeps its Mode B verdicts: `state/mode_b.json`, by unit.

`record_mode_b` writes one down once it is accepted. The audit and the monitor read them, so that a
function of such a unit counts as Mode B, with the blocker that was proven for it.
"""
from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from core.codec import Record, require
from core.filelock import atomic_update_json, read_json
from modes.mode_b_object import BlockerProvenance, ModeBVerdict, provenance_problem

SCHEMA = "mode-b-blockers/1"
RECORDS = Path("state", "mode_b.json")


@dataclass(frozen=True)
class ModeBRecord(Record):
    """`functions` are those of the unit that were exact in their objects, by build."""

    provenance: BlockerProvenance
    functions: dict[str, tuple[str, ...]]

    @property
    def problem(self) -> str | None:
        """Why the blocker does not ground Mode B. Whether its compiler has come to this machine
        since is not asked: the records of a workspace mean the same on every machine."""
        return provenance_problem(self.provenance.unit, self.provenance, lambda _: False)

    @property
    def blocker(self) -> str:
        """The blocker in one line, or empty if it is none."""
        if self.problem:
            return ""
        kind = self.provenance.kind.replace("_", " ")
        return f"{kind}: {self.provenance.reason} ({'; '.join(self.provenance.evidence)})"


def records_path(workspace: str | os.PathLike[str]) -> Path:
    return Path(workspace) / RECORDS


def record_mode_b(workspace: str | os.PathLike[str], unit: str, verdict: ModeBVerdict) -> ModeBRecord:
    """Write the verdict down for `unit`, in place of an earlier one."""
    require(verdict.accepted and verdict.provenance is not None, f"{unit}: Mode B was not accepted")
    functions: dict[str, tuple[str, ...]] = {}
    for build, name in sorted(verdict.reports):
        functions[build] = (*functions.get(build, ()), name)
    record = ModeBRecord(verdict.provenance, functions)

    def add(data: dict | None) -> dict:
        data = data or {"schema": SCHEMA, "units": {}}
        require(data.get("schema") == SCHEMA, f"{RECORDS.name} is no {SCHEMA}")
        data["units"][unit] = record.to_json()
        return data

    atomic_update_json(records_path(workspace), add)
    return record


def read_mode_b(workspace: str | os.PathLike[str]) -> dict[str, ModeBRecord]:
    """The records by unit; ValueError for a file that is none."""
    data = read_json(records_path(workspace), None)
    if data is None:
        return {}
    require(isinstance(data, dict) and data.get("schema") == SCHEMA, f"{RECORDS.name} is no {SCHEMA}")
    require(isinstance(data.get("units"), dict), f"{RECORDS.name} has no units")
    return {unit: ModeBRecord.from_json(found, unit) for unit, found in data["units"].items()}


def _parts(unit: str) -> tuple[str, ...]:
    plain = PurePosixPath(unit.replace("\\", "/").casefold())
    return plain.with_suffix("").parts if plain.name else ()


def record_of(unit: str, records: Mapping[str, ModeBRecord]) -> ModeBRecord | None:
    """The record of a unit, which either side may name by a shorter path. None where the shorter
    one fits several units."""
    wanted = _parts(unit)
    if not wanted:
        return None
    found = []
    for name, record in records.items():
        known = _parts(name)
        if known == wanted:
            return record
        shorter = min(len(known), len(wanted))
        if shorter and known[-shorter:] == wanted[-shorter:]:
            found.append(record)
    return found[0] if len(found) == 1 else None
