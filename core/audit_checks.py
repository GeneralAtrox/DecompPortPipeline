"""The checks of `core.audit`. Each takes the audit's state and adds its findings to it."""
from __future__ import annotations

import hashlib
import os
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.audit import Finding
from core.cxx.c_phases import included_names, plain_text
from core.cleanroom import (
    MARKER,
    CleanRoomViolation,
    assert_clean_room_path,
    flag_paths,
    refuse_forbidden_names,
)
from core.codec import SchemaError, load_json_file
from core.wave.failure_reason import clipped
from core.headers.snapshot import MANIFEST, snapshot_root
from core.wave.orch_types import LedgerEntry
from core.schema import ProvenanceRecord
from core.wave.verdict_memo import PASS, VerdictMemo, builds_of
from core.workspace_facts import MODES, PROJECT_FILE, WorkspaceFacts, rows, table
from modes.mode_c.audit import check_mode_c
from symbols.graph import SymbolGraph, is_placeholder

VERDICTS = Path("state", "verdicts")
_SHARD = re.compile(r"[0-9a-f]{2}\.json")
_SCANNED = (".work", "state")  # the folders that the pipeline itself fills
_PATH_KEYS = frozenset(
    "path source origin header_roots include_roots matched_source_path pch_header".split()
)
_LITERAL = re.compile(r'"(?:\\.|[^"\\\n])*"|' + r"'(?:\\.|[^'\\\n])*'")
_WORD = re.compile(r"[A-Za-z_]\w*")


@dataclass
class Audit:
    facts: WorkspaceFacts
    findings: list[Finding] = field(default_factory=list)
    checked: Counter[str] = field(default_factory=Counter)
    modes: dict[str, dict[str, int]] = field(default_factory=dict)
    sources: dict[str, bytes] = field(default_factory=dict)  # matched sources that are intact

    def error(self, code: str, where: str, detail: str) -> None:
        self.findings.append(Finding("error", code, where, detail))

    def warn(self, code: str, where: str, detail: str) -> None:
        self.findings.append(Finding("warning", code, where, detail))


def check_artifacts(audit: Audit) -> None:
    facts = audit.facts
    for name, state in facts.states.items():
        if state.startswith("damaged"):
            audit.error("damaged-artifact", name, state)
    ingest, symbols = facts.documents.get("ingest"), facts.documents.get("symbols")
    if ingest and symbols and symbols.get("ingest_key") != ingest.get("key"):
        audit.warn("outdated-artifact", "symbols", "made from another ingest.json")
    if facts.ledger.functions and ingest is None:
        audit.warn("no-ingest", "ingest", "compiler gaps are unknown, so modes may be too good")


# --- programs ----------------------------------------------------------------------------------


def check_binaries(audit: Audit) -> None:
    ingested: dict[tuple[Any, Any], list[dict[str, Any]]] = {}
    for row in rows(audit.facts.documents.get("ingest"), "binaries"):
        ingested.setdefault((row.get("build"), row.get("name")), []).append(row)
    for build in audit.facts.project.builds:
        part_re = re.compile(rf"{re.escape(build.id)}/\d+")
        for spec in build.binaries:
            where = f"{build.id}/{spec.name}"
            sha1, sha256 = hashlib.sha1(), hashlib.sha256()
            try:
                with open(assert_clean_room_path(audit.facts.root / spec.path), "rb") as handle:
                    while block := handle.read(1 << 20):
                        sha1.update(block)
                        sha256.update(block)
            except CleanRoomViolation as error:
                audit.error("clean-room", where, str(error))
                continue
            except OSError as error:
                audit.error("binary-missing", where, f"{spec.path}: {error.strerror}")
                continue
            audit.checked["binaries"] += 1
            if spec.sha1 is None:
                audit.error("no-sha1", where, "the project gives no sha1, so nothing says that it is the original")
            elif sha1.hexdigest() != spec.sha1:
                audit.error("binary-sha1", where, f"is {sha1.hexdigest()}, not {spec.sha1}")
            matched = ingested.get((build.id, spec.name), ())
            if not matched:
                continue
            if (
                build.format == "ps2"
                and build.function_inputs is not None
                and all(part_re.fullmatch(str(r.get("key") or "")) for r in matched)
            ):
                file_hashes = {r.get("file_sha256") for r in matched if r.get("file_sha256") is not None}
                if file_hashes:
                    if file_hashes != {sha256.hexdigest()}:
                        audit.error("binary-changed", where, "is not the file that was onboarded")
                else:
                    audit.warn("outdated-artifact", where, "part ingest lacks file_sha256; re-run onboard")
            else:
                known = matched[-1].get("sha256")
                if known is not None and known != sha256.hexdigest():
                    audit.error("binary-changed", where, "is not the file that was onboarded")


# --- the ledger --------------------------------------------------------------------------------


def check_ledger(audit: Audit) -> None:
    """Every match: its source as it was saved, and a PASS in the memo for each build."""
    memo = VerdictMemo(audit.facts.root / VERDICTS)
    wanted = {clipped(one.request.request_id) for one in audit.facts.requests}
    for name, entry in audit.facts.ledger.functions.items():
        if entry.is_match:
            _check_source(audit, name, entry)
            _check_verdicts(audit, name, entry, memo)
        elif entry.outcome == "TAMPER":
            audit.warn("tamper", name, entry.reason or "a worker's attempt was refused")
        elif entry.outcome == "HEADER_REQUEST" and entry.reason not in wanted:
            audit.warn("lost-request", name, f"no header request {entry.reason!r} is in the queue")


def _check_source(audit: Audit, name: str, entry: LedgerEntry) -> None:
    if not entry.matched_source_path or not entry.source_sha256:
        audit.error("source-unnamed", name, "the match names no source or no hash")
        return
    try:
        path = assert_clean_room_path(audit.facts.root / entry.matched_source_path)
        source = path.read_bytes()
    except CleanRoomViolation as error:
        audit.error("clean-room", name, str(error))
        return
    except OSError as error:
        audit.error("source-missing", name, f"{entry.matched_source_path}: {error.strerror}")
        return
    audit.checked["sources"] += 1
    if hashlib.sha256(source).hexdigest() != entry.source_sha256:
        audit.error("source-tampered", name, f"{entry.matched_source_path} has another SHA-256")
        return
    audit.sources[name] = source


def _check_verdicts(audit: Audit, name: str, entry: LedgerEntry, memo: VerdictMemo) -> None:
    if entry.match_ratio != 1.0 or not entry.closed_builds:
        audit.error("match-incomplete", name, "a match needs a ratio of 1 and a closed build")
    if not entry.verdict_keys:
        audit.error("verdict-missing", name, "the match names no verdict")
    closed, proven = sorted(entry.closed_builds), sorted(entry.verdict_keys)
    if closed != proven:  # a build that is named twice differs too
        audit.error("verdict-builds", name, f"it closes {closed}, and has verdicts for {proven}")
    if unknown := sorted({*closed, *proven} - audit.facts.build_names):
        audit.error("verdict-builds", name, f"the project has no build {', '.join(unknown)}")
    for build, key in entry.verdict_keys.items():
        try:
            found = memo.lookup(key)
        except (OSError, ValueError) as error:
            audit.error("verdict-missing", name, f"{build}: {error}")
            continue
        audit.checked["verdicts"] += 1
        if found is None:
            audit.error("verdict-missing", name, f"{build}: no PASS is remembered; run the wave again")
        elif found.get("symbol_id") != name:
            audit.error("verdict-missing", name, f"{build}: its PASS is of {found.get('symbol_id')}")
        elif build not in (builds := builds_of(found)):
            shown = ", ".join(sorted(builds)) or "no build"
            audit.error("verdict-builds", name, f"{build}: its PASS is of {shown}")


def check_memo(audit: Audit) -> None:
    folder = audit.facts.root / VERDICTS
    shards = sorted(p for p in folder.glob("*.json") if _SHARD.fullmatch(p.name))
    for shard in shards:
        where = f"{VERDICTS.as_posix()}/{shard.name}"
        try:
            entries = load_json_file(shard)
        except (OSError, ValueError, RecursionError) as error:
            audit.warn("memo-damaged", where, f"its verdicts are lost: {error}")
            continue
        for key, value in entries.items() if isinstance(entries, dict) else [("", None)]:
            is_pass = isinstance(value, dict) and value.get("verdict") == PASS
            if not (is_pass and re.fullmatch(r"[0-9a-f]{64}", key) and key[:2] == shard.stem):
                audit.error("memo-invalid", where, f"{key[:16] or 'content'} is no PASS of this file")


# --- names -------------------------------------------------------------------------------------


def check_names(audit: Audit) -> None:
    """No placeholder is anywhere a name, and every name comes from a claim that counts."""
    graph = SymbolGraph()
    claims = audit.facts.documents.get("provenance", {}).get("claims", [])
    for index, row in enumerate(claims if isinstance(claims, list) else [None]):
        try:
            claim = ProvenanceRecord.from_json(row, f"claims[{index}]")
        except SchemaError as error:
            audit.error("claim-invalid", "provenance", str(error))
            continue
        audit.checked["claims"] += 1
        if not graph.add(claim):
            where = f"{claim.build_id} {claim.symbol_id}"
            audit.error("placeholder", where, f"{claim.source} claims {claim.name!r}")
    for key, build in table(audit.facts.documents.get("symbols"), "builds").items():
        for row in rows(build, "names"):
            name, where = str(row.get("name") or ""), f"{key} {row.get('symbol_id')}"
            audit.checked["names"] += 1
            if is_placeholder(name):
                audit.error("placeholder", where, f"symbols.json names it {name!r}")
            elif graph.name(key, str(row.get("symbol_id"))) != name:
                audit.error("no-provenance", where, f"no claim gives it the name {name!r}")


def placeholders_in(source: bytes) -> list[str]:
    """The made-up names in a source's code. Comments and literals do not count."""
    text = _LITERAL.sub(" ", plain_text(source.decode("utf-8", "replace")))
    return sorted(word for word in set(_WORD.findall(text)) if is_placeholder(word))


def check_modes(audit: Audit) -> None:
    """Count the ledger by mode. Mode B says what blocks it, and only a blocker that is proven for
    the very function may leave a made-up name in its source. That is still a finding."""
    audit.modes = {mode: {"functions": 0, "matched": 0} for mode in MODES}
    for name, entry in audit.facts.ledger.functions.items():
        placed = audit.facts.placement(name, entry)
        audit.modes[placed.mode]["functions"] += 1
        audit.modes[placed.mode]["matched"] += entry.is_match
        if placed.mode == "mode_b" and not placed.blockers:
            unit = f"unit {placed.unit}" if placed.unit else "its unit, which no packet shows"
            detail = f"neither the ledger nor ingest.json, for {unit}, says what blocks it"
            audit.error("mode-b-ungrounded", name, detail)
        excused = not entry.is_match or audit.facts.is_proven_mode_b(name, entry)
        report = audit.warn if placed.mode != "mode_a" and excused else audit.error
        if is_placeholder(name):
            report("placeholder", name, f"a {placed.mode} function has no real name")
        if found := placeholders_in(audit.sources.get(name, b"")):
            shown = ", ".join(found[:5]) + (", ..." if len(found) > 5 else "")
            report("placeholder", name, f"its {placed.mode} source has {shown}")
    for unit, record in audit.facts.mode_b.items():
        for problem in audit.facts.record_problems(unit, record):
            audit.error("mode-b-ungrounded", f"unit {unit}", problem)
    for where, verdict in _capped(audit.facts):
        if not str(verdict.get("compiler_gap_reason") or "").strip():
            audit.error("mode-b-ungrounded", where, "ingest.json caps it and gives no reason")


def _capped(facts: WorkspaceFacts) -> Iterator[tuple[str, dict]]:
    document = facts.documents.get("ingest")
    for gap in rows(document, "gaps"):
        yield f"{gap.get('binary')} {gap.get('unit') or '(program)'}", gap
    for binary in rows(document, "binaries"):
        found = {"(program)": binary.get("fingerprint")}
        found |= table(binary, "units") | {
            f"declared {unit}": value for unit, value in table(binary, "declared").items()
        }
        for unit, verdict in found.items():
            if isinstance(verdict, dict) and verdict.get("mode_cap"):
                yield f"{binary.get('key')} {unit}", verdict


# --- the clean room ----------------------------------------------------------------------------


def check_clean_room(audit: Audit) -> None:
    """No path in a config, an artifact or a matched source, and no folder that the pipeline
    filled, leads to a clean-room repository."""
    root = audit.facts.root
    for name, document in audit.facts.documents.items():
        _check_paths(audit, name, _named_paths(document))
    for name, entry in audit.facts.ledger.functions.items():
        _check_paths(audit, name, [entry.matched_source_path])
    for name, source in audit.sources.items():
        _check_paths(audit, name, included_names(source))
    configs = [path for path in sorted(root.glob("*.json")) if path.name != PROJECT_FILE]
    for file in [*configs, *sorted(snapshot_root(root).glob(f"*/{MANIFEST}"))]:
        where = file.relative_to(root).as_posix()
        try:
            content = load_json_file(file)
            _check_paths(audit, where, [*_named_paths(content), *_flags(content)])
        except CleanRoomViolation as error:  # a response file hides its flags
            audit.error("clean-room", where, str(error))
        except (OSError, ValueError, RecursionError) as error:
            audit.error("damaged-artifact", where, str(error))
        else:
            if file in configs:
                _check_paths(audit, where, _all_paths(content))
    for name in _SCANNED:
        if os.path.lexists(root / name):
            _scan(audit, root / name)


def _check_paths(audit: Audit, where: str, paths) -> None:
    for text in sorted(set(filter(None, paths))):
        audit.checked["paths"] += 1
        try:
            refuse_forbidden_names(text)
            if os.path.isabs(text):
                assert_clean_room_path(text)
        except CleanRoomViolation as error:
            audit.error("clean-room", where, str(error))
        except OSError as error:
            audit.error("unreadable", where, f"{text}: {error.strerror}")


def _named_paths(value: Any, *, is_path: bool = False) -> Iterator[str]:
    """The texts under a key that holds paths, at any depth."""
    if isinstance(value, dict):
        for key, inner in value.items():
            yield from _named_paths(inner, is_path=key in _PATH_KEYS)
    elif isinstance(value, list):
        for inner in value:
            yield from _named_paths(inner, is_path=is_path)
    elif is_path and isinstance(value, str):
        yield value


def _flags(manifest: Any) -> Iterator[str]:
    for entry in rows(manifest, "pch"):
        yield from flag_paths(flag for flag in entry.get("cflags", ()) if isinstance(flag, str))


def _all_paths(value: Any) -> Iterator[str]:
    """Every text of a settings file that looks like a path."""
    if isinstance(value, (dict, list)):
        for inner in value.values() if isinstance(value, dict) else value:
            yield from _all_paths(inner)
    elif isinstance(value, str) and re.search(r"[\\/]", value):
        yield value


def _scan(audit: Audit, top: Path) -> None:
    """A link is checked where it leads to, and not entered."""
    _check_paths(audit, top.name, [os.fspath(top)])
    pending = [os.fspath(top)]
    while pending:
        folder = pending.pop()
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    audit.checked["files"] += 1
                    if entry.name.casefold() == MARKER.casefold():
                        raise CleanRoomViolation(f"{folder} is a clean-room repository")
                    if entry.is_symlink() or entry.is_junction():
                        assert_clean_room_path(entry.path)
                    elif entry.is_dir():
                        refuse_forbidden_names(entry.name)
                        pending.append(entry.path)
        except (FileNotFoundError, NotADirectoryError):
            continue  # a running wave removed it
        except CleanRoomViolation as error:
            audit.error("clean-room", os.path.relpath(folder, audit.facts.root), str(error))
        except OSError as error:
            audit.error("unreadable", os.path.relpath(folder, audit.facts.root), str(error))


CHECKS = (
    check_artifacts, check_binaries, check_ledger, check_memo, check_names, check_modes,
    check_mode_c, check_clean_room,
)  # fmt: skip
