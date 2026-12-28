"""Workspace audit checks for quarantined Mode C behavioral verdicts (`state/mode_c.json`)."""
from __future__ import annotations

import hashlib
from pathlib import Path, PurePosixPath

from core.cleanroom import CleanRoomViolation, assert_clean_room_path
from core.codec import load_json_file
from core.stamp import slug

_FORBIDDEN_DIRS = ((".work", "wave", "matched"), ("state", "best"))


def _in_forbidden_dir(source_path: str) -> bool:
    parts = tuple(p.casefold() for p in PurePosixPath(source_path.replace("\\", "/")).parts)
    return any(parts[: len(prefix)] == prefix for prefix in _FORBIDDEN_DIRS)


def _memo_symbols(root: Path) -> set[str]:
    found: set[str] = set()
    folder = root / "state" / "verdicts"
    if not folder.is_dir():
        return found
    for shard in folder.glob("*.json"):
        try:
            entries = load_json_file(shard)
        except (OSError, ValueError, RecursionError):
            continue
        if isinstance(entries, dict):
            for value in entries.values():
                if isinstance(value, dict) and value.get("verdict") == "PASS":
                    if sym := value.get("symbol_id"):
                        found.add(str(sym))
    return found


def check_mode_c(audit) -> None:
    """Verify every `state/mode_c.json` record and enforce strict quarantine from exact matches."""
    facts = audit.facts
    memo_pass = _memo_symbols(facts.root) if facts.mode_c or any(
        e.outcome == "MODE_C_ACCEPTED" for e in facts.ledger.functions.values()
    ) else set()

    for fn_id, record in facts.mode_c.items():
        audit.checked["mode_c"] += 1
        if problem := record.problem:
            audit.error("mode-c-invalid", fn_id, problem)
        if _in_forbidden_dir(record.source_path):
            audit.error("mode-c-quarantine", fn_id, f"source lives in exact-match folder {record.source_path}")
        try:
            path = assert_clean_room_path(facts.root / record.source_path)
            data = path.read_bytes()
        except CleanRoomViolation as error:
            audit.error("clean-room", fn_id, str(error))
        except OSError as error:
            audit.error("mode-c-source-missing", fn_id, f"{record.source_path}: {error.strerror}")
        else:
            if hashlib.sha256(data).hexdigest() != record.source_sha256:
                audit.error("mode-c-source-tampered", fn_id, f"{record.source_path} has another SHA-256")

        entry = facts.ledger.functions.get(fn_id)
        if entry is not None:
            if entry.is_match or entry.closed_builds or entry.verdict_keys or entry.matched_source_path:
                audit.error("mode-c-quarantine", fn_id, "Mode C function cannot also be exact-matched")
            if entry.outcome == "MODE_C_ACCEPTED" and fn_id in memo_pass:
                audit.error("mode-c-quarantine", fn_id, "Mode C function has a PASS in VerdictMemo")
            best_file = facts.root / "state" / "best" / f"{slug(fn_id)}.cpp"
            if entry.outcome == "MODE_C_ACCEPTED" and best_file.is_file():
                try:
                    if hashlib.sha256(best_file.read_bytes()).hexdigest() == record.source_sha256:
                        audit.error("mode-c-quarantine", fn_id, "Mode C source leaked into state/best")
                except OSError:
                    pass

    for fn_id, entry in facts.ledger.functions.items():
        if entry.outcome != "MODE_C_ACCEPTED":
            continue
        if fn_id not in facts.mode_c:
            audit.error("mode-c-missing", fn_id, "ledger claims MODE_C_ACCEPTED without state/mode_c.json")
        if entry.closed_builds or entry.verdict_keys or entry.matched_source_path:
            audit.error("mode-c-quarantine", fn_id, "MODE_C_ACCEPTED entry must not carry exact-match fields")
        if fn_id in memo_pass:
            audit.error("mode-c-quarantine", fn_id, "MODE_C_ACCEPTED function has a PASS in VerdictMemo")
