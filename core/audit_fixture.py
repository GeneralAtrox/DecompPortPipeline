"""One small, sound workspace, and ways to change it, for the plants and tests of the audit. Its
program is a few made-up bytes; nothing is run."""
from __future__ import annotations

import hashlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from core.filelock import read_json, write_json
from core.onboard.onboard import INGEST_SCHEMA
from core.onboard.symbols import SYMBOLS_SCHEMA
from core.wave.orch_matched import MatchedSources
from core.wave.orch_support import ledger_path, record_entry
from core.wave.orch_types import LedgerEntry
from core.schema import PROJECT_SCHEMA, FastVerifyResult, ProvenanceRecord
from core.stamp import slug
from core.wave.verdict_memo import VerdictMemo
from core.workspace_facts import DOCUMENTS
from symbols.graph import SymbolGraph

BUILD, PROGRAM = "V1", "game.exe"
FIRST, SECOND, CAPPED = "?Tick@Hut@@QAEHH@Z", "?Draw@Hut@@QAEXXZ", "?Log@Pen@@QAAXPBDZZ"
GAP = "no compiler msvc6.0_rtm is in the registry"
SOURCE = "int Hut::Tick(int days) { return days * 3; } // was sub_401000\n"


def small_workspace(root: Path) -> Path:
    """Two matches in Mode A and one function in Mode B; returns its `project.json`."""
    root.mkdir(parents=True)
    program = b"MZ not a program" * 8
    (root / PROGRAM).write_bytes(program)
    binary = {"name": PROGRAM, "path": PROGRAM, "sha1": hashlib.sha1(program).hexdigest()}
    build = {
        "id": BUILD, "role": "target", "format": "pe_coff", "arch": "x86_32", "binaries": [binary],
    }  # fmt: skip
    write_json(root / "project.json", {
        "schema": PROJECT_SCHEMA, "name": "small", "adapter": "generic", "primary_build": BUILD,
        "builds": [build],
    })  # fmt: skip
    graph = SymbolGraph(
        ProvenanceRecord(BUILD, f"0x{0x401000 + 16 * i:08X}", name, "debug_info", "game.map", 1.0)
        for i, name in enumerate((FIRST, SECOND, CAPPED))
    )
    names = [
        {"symbol_id": one.symbol_id, "name": one.name, "stream": one.stream, "source": one.source}
        for one in graph.resolved()
    ]
    cap = {"compiler_id": "msvc6.0_rtm", "mode_cap": "mode_b", "compiler_gap_reason": GAP}
    fine = {"compiler_id": "msvc6.5_sp5"}
    write_json(root / DOCUMENTS["provenance"][0], graph.to_json())
    write_json(root / DOCUMENTS["symbols"][0], {
        "schema": SYMBOLS_SCHEMA, "ingest_key": "k", "builds": {BUILD: {"names": names}},
    })  # fmt: skip
    write_json(root / DOCUMENTS["ingest"][0], {
        "schema": INGEST_SCHEMA, "key": "k", "gaps": [{"binary": BUILD, "unit": "Pen.cpp", **cap}],
        "binaries": [{
            "key": BUILD, "build": BUILD, "role": "target", "name": PROGRAM, "path": PROGRAM,
            "sha256": hashlib.sha256(program).hexdigest(), "fingerprint": fine, "declared": {},
            "units": {"Hut.cpp": fine, "Pen.cpp": cap},
        }],
    })  # fmt: skip
    for unit, name in (("Hut.cpp", FIRST), ("Hut.cpp", SECOND), ("Pen.cpp", CAPPED)):
        (root / ".work/prepare/units" / slug(unit) / slug(name)).mkdir(parents=True)
    add_match(root, FIRST, SOURCE)
    add_match(root, SECOND, "void Hut::Draw() {}\n")
    record_entry(root, CAPPED, LedgerEntry("MODE_B_CAPPED", 0.8))
    return root / "project.json"


def add_match(root: Path, name: str, source: str) -> LedgerEntry:
    """What a wave writes down for a match."""
    path, digest = MatchedSources(root).save(name, source.encode())
    key = hashlib.sha256(f"{name}\0{source}".encode()).hexdigest()
    size = len(source)
    result = FastVerifyResult(BUILD, name, True, True, True, 1.0, size, size)
    VerdictMemo(root / "state" / "verdicts").record(key, result)
    entry = LedgerEntry(
        "MATCHED_6A", 1.0, (BUILD,), closed_by="starter", matched_source_path=path,
        source_sha256=digest, verdict_keys={BUILD: key},
    )  # fmt: skip
    record_entry(root, name, entry, "refuted")
    return entry


def edit_json(path: Path, change: Callable[[Any], object]) -> None:
    content = read_json(path)
    change(content)
    write_json(path, content)


def edit_ledger(change: Callable[[dict], object]) -> Callable[[Path], None]:
    return lambda root: edit_json(ledger_path(root), lambda data: change(data["functions"]))


def edit_project(change: Callable[[dict], object]) -> Callable[[Path], None]:
    return lambda root: edit_json(root / "project.json", change)


def edit_artifact(name: str, change: Callable[[dict], object]) -> Callable[[Path], None]:
    return lambda root: edit_json(root / DOCUMENTS[name][0], change)
