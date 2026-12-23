"""PASS-only memo of verification verdicts, keyed by `stamp.verdict_key`.

A FAIL is never written, so a function that failed is always verified again. Entries are spread
over 256 small JSON files by key prefix, which keeps updates cheap and lock contention low.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from core.filelock import atomic_update_json, read_json
from core.schema import FastVerifyResult

PASS = "PASS"
_KEY = re.compile(r"[0-9a-f]{64}")


class VerdictMemo:
    def __init__(self, directory: str | os.PathLike[str]) -> None:
        self.directory = Path(directory)

    def _shard(self, key: str) -> Path:
        if not _KEY.fullmatch(key):
            raise ValueError(f"not a verdict key: {key!r}")
        return self.directory / f"{key[:2]}.json"

    def lookup(self, key: str) -> dict[str, Any] | None:
        """The stored PASS entry for `key`, or None when it must be verified."""
        entry = read_json(self._shard(key), {}).get(key)
        if isinstance(entry, dict) and entry.get("verdict") == PASS:
            return entry
        return None

    def record(self, key: str, result: FastVerifyResult) -> bool:
        """Store a verified result. Returns True when `key` is now a cached PASS.

        A FAIL is not stored. If the same key had a PASS, the two verdicts contradict each other,
        so the PASS is dropped and the next run verifies again.
        """
        known = self.lookup(key) is not None
        if known == result.verified:
            return known
        if result.verified:
            entry = {
                "verdict": PASS,
                "build_id": result.build_id,
                "symbol_id": result.symbol_id,
                "size": result.target_size,
            }
            atomic_update_json(self._shard(key), lambda shard: {**shard, key: entry}, default={})
            return True
        atomic_update_json(
            self._shard(key),
            lambda shard: {k: v for k, v in shard.items() if k != key},
            default={},
        )
        return False
