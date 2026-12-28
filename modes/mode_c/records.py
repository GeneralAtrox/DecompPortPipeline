"""Where a workspace keeps its Mode C behavioral verdicts: `state/mode_c.json`.

Mode C verdicts are strictly quarantined from byte-exact Mode A/B matches:
- Sources are written under `state/mode_c/<slug>.cpp`, never `.work/wave/matched/` or `state/best/`.
- No hidden vector contents are stored.
- Ledger entries remain `MODE_C_ACCEPTED` (`is_match == False`) with zero `VerdictMemo` entries.
"""
from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.cleanroom import assert_clean_room_path
from core.codec import Record, require
from core.filelock import atomic_update_json, atomic_write_bytes, read_json
from core.stamp import slug

SCHEMA = "mode-c-behavioral/1"
RECORDS = Path("state", "mode_c.json")
SOURCES_DIR = Path("state", "mode_c")
_SHA256 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class ModeCRecord(Record):
    """One quarantined Mode C behavioral verdict."""

    function: str
    arch: str
    engine: str
    source_sha256: str
    source_path: str
    blocks_hit: int
    blocks_total: int
    mutants_killed: int
    mutants_total: int
    dev_vectors: int
    hidden_vectors: int
    seed: int = 1
    unit: str = ""

    @property
    def problem(self) -> str | None:
        if not self.function.strip() or not self.arch.strip() or not self.engine.strip():
            return "missing function, arch, or engine"
        if not _SHA256.fullmatch(self.source_sha256):
            return "source_sha256 is not a SHA-256"
        if not self.source_path.strip():
            return "missing source_path"
        if self.blocks_total <= 0 or self.blocks_hit * 100 < 90 * self.blocks_total:
            return f"coverage {self.blocks_hit}/{self.blocks_total} is below 90%"
        if self.mutants_total <= 0 or self.mutants_killed != self.mutants_total:
            return f"mutants {self.mutants_killed}/{self.mutants_total} not all killed"
        if self.dev_vectors < 48 or self.hidden_vectors < 48:
            return f"vectors {self.dev_vectors}/{self.hidden_vectors} below 48/48"
        return None


def records_path(workspace: str | os.PathLike[str]) -> Path:
    return Path(workspace) / RECORDS


def record_mode_c(
    workspace: str | os.PathLike[str],
    fn_id: str,
    verdict: Mapping[str, Any],
    source: bytes,
    *,
    unit: str = "",
) -> ModeCRecord:
    """Persist an accepted Mode C verdict and its quarantined source under `state/mode_c/`."""
    require(verdict.get("mode") == "C" and verdict.get("behavioral_accepted") is True,
            f"{fn_id}: Mode C was not accepted")
    root = Path(workspace)
    rel_source = (SOURCES_DIR / f"{slug(fn_id)}.cpp").as_posix()
    source_file = assert_clean_room_path(root / rel_source)
    digest = hashlib.sha256(source).hexdigest()
    mutants = verdict.get("mutants") or {}
    killed = sum(1 for v in mutants.values() if v == "killed")
    req_vecs = verdict.get("requested_vectors") or {}
    record = ModeCRecord(
        function=str(verdict.get("function") or fn_id),
        arch=str(verdict.get("arch") or ""),
        engine=str(verdict.get("engine") or ""),
        source_sha256=digest,
        source_path=rel_source,
        blocks_hit=int(verdict.get("blocks_hit") or 0),
        blocks_total=int(verdict.get("blocks_total") or 0),
        mutants_killed=killed,
        mutants_total=len(mutants),
        dev_vectors=int(req_vecs.get("dev") or 0),
        hidden_vectors=int(req_vecs.get("hidden") or 0),
        seed=int(verdict.get("seed") or 1),
        unit=unit,
    )
    if problem := record.problem:
        raise ValueError(f"{fn_id}: invalid Mode C verdict: {problem}")
    atomic_write_bytes(source_file, source)

    def add(data: dict | None) -> dict:
        data = data or {"schema": SCHEMA, "functions": {}}
        require(data.get("schema") == SCHEMA, f"{RECORDS.name} is no {SCHEMA}")
        data["functions"][fn_id] = record.to_json()
        return data

    atomic_update_json(records_path(root), add)
    return record


def read_mode_c(workspace: str | os.PathLike[str]) -> dict[str, ModeCRecord]:
    """Read `state/mode_c.json` by fn_id; returns {} when absent, raises ValueError when damaged."""
    data = read_json(records_path(workspace), None)
    if data is None:
        return {}
    require(isinstance(data, dict) and data.get("schema") == SCHEMA, f"{RECORDS.name} is no {SCHEMA}")
    require(isinstance(data.get("functions"), dict), f"{RECORDS.name} has no functions")
    return {fn_id: ModeCRecord.from_json(found, fn_id) for fn_id, found in data["functions"].items()}
