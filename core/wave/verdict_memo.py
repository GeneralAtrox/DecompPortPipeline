"""PASS-only memo of verification verdicts, keyed by `stamp.verdict_key`.

A FAIL is never written, so a function that failed is always verified again. Entries are spread
over 256 small JSON files by key prefix, which keeps updates cheap and lock contention low.

Builds whose functions are the same share a key. `build_ids` names every build that was verified
under it, and `build_id` is the last of them.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from core.filelock import FileLock, lock_path_for, read_json, write_json
from core.schema import FastVerifyResult

PASS = "PASS"
_KEY = re.compile(r"[0-9a-f]{64}")


def builds_of(entry: dict[str, Any] | None) -> frozenset[str]:
    """The builds that an entry of `lookup` was verified for. One from before there was a list has
    only its `build_id`; a list that is damaged names none."""
    if entry is None:
        return frozenset()
    found = entry.get("build_ids", [entry.get("build_id")])
    if not isinstance(found, list) or not all(isinstance(one, str) for one in found):
        return frozenset()
    return frozenset(found)


class VerdictMemo:
    def __init__(self, directory: str | os.PathLike[str]) -> None:
        self.directory = Path(directory)

    def _shard(self, key: str) -> Path:
        if not _KEY.fullmatch(key):
            raise ValueError(f"not a verdict key: {key!r}")
        return self.directory / f"{key[:2]}.json"

    @staticmethod
    def _read(path: Path) -> dict[str, Any] | None:
        """The shard's entries, or None when the file does not hold a JSON object.

        A damaged shard costs its cached verdicts and nothing else; the next write replaces it.
        """
        try:
            shard = read_json(path, {})
        except (ValueError, RecursionError):
            return None
        return shard if isinstance(shard, dict) else None

    def lookup(self, key: str) -> dict[str, Any] | None:
        """The stored PASS entry for `key`, or None when it must be verified."""
        return self._pass_in(self._read(self._shard(key)), key)

    @staticmethod
    def _pass_in(shard: dict[str, Any] | None, key: str) -> dict[str, Any] | None:
        entry = (shard or {}).get(key)
        return entry if isinstance(entry, dict) and entry.get("verdict") == PASS else None

    def record(self, key: str, result: FastVerifyResult) -> bool:
        """Store a verified result, beside the builds that the key was verified for before.
        Returns True when `key` is now a cached PASS.

        A FAIL is not stored. If the same key had a PASS, the two verdicts contradict each other,
        so the PASS is dropped and the next run verifies again. The old state is read under the
        lock, so a FAIL also drops a PASS that another process was storing at the same time.
        """
        path = self._shard(key)
        with FileLock(lock_path_for(path)):
            stored = self._read(path)
            shard = {k: v for k, v in (stored or {}).items() if k != key}
            if result.verified:
                known = self._pass_in(stored, key)
                is_same = known is not None and known.get("symbol_id") == result.symbol_id
                builds = (builds_of(known) if is_same else frozenset()) | {result.build_id}
                shard[key] = {
                    "verdict": PASS,
                    "build_id": result.build_id,
                    "build_ids": sorted(builds),
                    "symbol_id": result.symbol_id,
                    "size": result.target_size,
                }
            if shard != stored:
                write_json(path, shard)
        return result.verified
