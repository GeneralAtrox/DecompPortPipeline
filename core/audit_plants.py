"""Tampered workspaces that the audit must refuse, and sound ones that it must pass.

Each is made afresh from one sound workspace. A fault counts as refused only if the audit names it
by the right kind of error, so one that is refused by accident survives. The programs are a few
made-up bytes; nothing is run.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from core.audit import AuditReport, audit_workspace
from core.cleanroom import FORBIDDEN_REPOS, MARKER, CleanRoomViolation
from core.filelock import read_json, write_json
from core.onboard import INGEST_SCHEMA
from core.onboard_symbols import SYMBOLS_SCHEMA
from core.orch_matched import MatchedSources
from core.orch_support import ledger_path, record_entry
from core.orch_types import LedgerEntry
from core.schema import PROJECT_SCHEMA, FastVerifyResult, ProvenanceRecord
from core.stamp import short_temp_dir, slug
from core.verdict_memo import VerdictMemo
from core.workspace_facts import DOCUMENTS
from modes.mode_b_object import BlockerProvenance
from modes.mode_b_records import SCHEMA, ModeBRecord, records_path
from symbols.graph import SymbolGraph
from symbols.plant_report import PlantReport, judge_plants

BUILD, PROGRAM = "V1", "game.exe"
FIRST, SECOND, CAPPED = "?Tick@Hut@@QAEHH@Z", "?Draw@Hut@@QAEXXZ", "?Log@Pen@@QAAXPBDZZ"
GAP = "no compiler msvc6.0_rtm is in the registry"
CLEAN_ROOM = "clean-room"
SOURCE = "int Hut::Tick(int days) { return days * 3; } // was sub_401000\n"
_MADE_UP, _FRIED = "sub_401000", "?Go@Fry@@QAEXXZ"
_ANY_REPO = min(FORBIDDEN_REPOS)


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


def _ledger(change: Callable[[dict], object]) -> Callable[[Path], None]:
    return lambda root: edit_json(ledger_path(root), lambda data: change(data["functions"]))


def _project(change: Callable[[dict], object]) -> Callable[[Path], None]:
    return lambda root: edit_json(root / "project.json", change)


def _artifact(name: str, change: Callable[[dict], object]) -> Callable[[Path], None]:
    return lambda root: edit_json(root / DOCUMENTS[name][0], change)


def _source_of(root: Path, name: str = FIRST) -> Path:
    return root / read_json(ledger_path(root))["functions"][name]["matched_source_path"]


def _marked(folder: Path) -> Path:
    folder.mkdir(parents=True)
    (folder / MARKER).write_text("test truth only", encoding="utf-8")
    return folder


def _outside_source(root: Path) -> None:
    file = _marked(root.parent / "truth") / "hut.cpp"
    file.write_text(SOURCE, encoding="utf-8")
    _ledger(lambda f: f[FIRST].update(matched_source_path=file.as_posix()))(root)


def _blank_gap(reason: str | None) -> Callable[[dict], None]:
    def change(data: dict) -> None:
        for verdict in (data["gaps"][0], data["binaries"][0]["units"]["Pen.cpp"]):
            verdict["compiler_gap_reason"] = reason

    return change


def _forget(root: Path) -> None:
    for shard in (root / "state" / "verdicts").glob("*.json"):
        shard.unlink()


def _remember(key: str, verdict: str) -> Callable[[Path], None]:
    """Write into a shard what the memo itself never does."""
    shard = Path("state", "verdicts", "0f.json")
    return lambda root: write_json(root / shard, {key: {"verdict": verdict}})


def _flip(root: Path, path: Path) -> None:
    data = bytearray(path.read_bytes())
    data[-2] ^= 1
    path.write_bytes(data)


def _placeholder_claim(data: dict) -> None:
    data["claims"][0]["name"] = _MADE_UP


def _placeholder_name(data: dict) -> None:
    data["builds"][BUILD]["names"][0]["name"] = _MADE_UP


def _swap_verdicts(functions: dict) -> None:
    functions[FIRST]["verdict_keys"] = functions[SECOND]["verdict_keys"]


def _mode_b(unit: str = "Fry.cpp", **change: Any) -> Callable[[Path], None]:
    """A Mode B record for a unit, and in that unit a function that a wave left to it."""
    given = {"kind": "link_order", "unit": unit, "reason": "the original has its data before Hut's",
             "evidence": ("map: Fry.obj 0x8c1000, Hut.obj 0x8c1040",)} | change  # fmt: skip
    record = ModeBRecord(BlockerProvenance(**given), {BUILD: (_FRIED,)})

    def plant(root: Path) -> None:
        units = lambda data: data["binaries"][0]["units"]  # noqa: E731
        _artifact("ingest", lambda d: units(d).update({"Fry.cpp": units(d)["Hut.cpp"]}))(root)
        (root / ".work/prepare/units" / slug("Fry.cpp") / slug(_FRIED)).mkdir(parents=True)
        write_json(records_path(root), {"schema": SCHEMA, "units": {unit: record.to_json()}})
        record_entry(root, _FRIED, LedgerEntry("MODE_B_CAPPED"))

    return plant


FAULTS: Mapping[str, tuple[str, Callable[[Path], object]]] = {
    "matched source with one bit changed": ("source-tampered", lambda r: _flip(r, _source_of(r))),
    "matched source gone": ("source-missing", lambda r: _source_of(r).unlink()),
    "another hash in the ledger": (
        "source-tampered", _ledger(lambda f: f[FIRST].update(source_sha256="0" * 64)),
    ),
    "match without a source": (
        "source-unnamed", _ledger(lambda f: f[FIRST].update(matched_source_path="")),
    ),
    "match without a verdict": ("verdict-missing", _ledger(lambda f: f[FIRST].pop("verdict_keys"))),
    "match with the verdict of another function": ("verdict-missing", _ledger(_swap_verdicts)),
    "match that the memo does not know": ("verdict-missing", _forget),
    "remembered FAIL": ("memo-invalid", _remember("0f" * 32, "FAIL")),
    "PASS in the shard of another key": ("memo-invalid", _remember("ab" * 32, "PASS")),
    "match with a ratio below 1": (
        "match-incomplete", _ledger(lambda f: f[FIRST].update(match_ratio=0.99)),
    ),
    "ledger with an unknown outcome": (
        "damaged-artifact", _ledger(lambda f: f[FIRST].update(outcome="MATCHED")),
    ),
    "wrong sha1 in the project": (
        "binary-sha1", _project(lambda p: p["builds"][0]["binaries"][0].update(sha1="0" * 40)),
    ),
    "program with one bit changed": ("binary-sha1", lambda r: _flip(r, r / PROGRAM)),
    "program gone": ("binary-missing", lambda r: (r / PROGRAM).unlink()),
    "changed program without a sha1": (
        "binary-changed",
        lambda r: (_project(lambda p: p["builds"][0]["binaries"][0].pop("sha1"))(r),
                   _flip(r, r / PROGRAM)),
    ),
    "Mode B with no reason": ("mode-b-ungrounded", _artifact("ingest", _blank_gap(None))),
    "Mode B with a blank reason": ("mode-b-ungrounded", _artifact("ingest", _blank_gap("  "))),
    "Mode B outcome that nothing blocks": (
        "mode-b-ungrounded", lambda r: record_entry(r, "?Eat@Hut@@QAEXXZ", LedgerEntry("MODE_B_CAPPED")),
    ),
    "Mode B as the default, with no blocker": (
        "mode-b-ungrounded", _project(lambda p: p.update(default_mode="mode_b")),
    ),
    "Mode B record without evidence": ("mode-b-ungrounded", _mode_b(evidence=())),
    "Mode B record with an unknown compiler": (
        "mode-b-ungrounded", _mode_b(kind="compiler_gap", reason="msvc6.0_special"),
    ),
    "Mode B record of another unit": ("mode-b-ungrounded", _mode_b("Pie.cpp")),
    "Mode B records that are none": (
        "damaged-artifact", lambda r: write_json(records_path(r), {"units": []}),
    ),
    "Mode A function without a real name": (
        "placeholder", lambda r: add_match(r, _MADE_UP, "int f() { return 1; }\n"),
    ),
    "Mode A source with a made-up field": (
        "placeholder", lambda r: add_match(r, FIRST, "int f(Hut* h) { return h->field_0x14; }\n"),
    ),
    "Mode A source with a made-up parameter": (
        "placeholder", lambda r: add_match(r, FIRST, "int f(int param_1) { return param_1; }\n"),
    ),
    "claim of a made-up name": ("placeholder", _artifact("provenance", _placeholder_claim)),
    "made-up name in symbols.json": ("placeholder", _artifact("symbols", _placeholder_name)),
    "name that no claim gives": (
        "no-provenance", _artifact("provenance", lambda data: data["claims"].pop()),
    ),
    "project in a clean-room repository": (
        CLEAN_ROOM, lambda r: (r / MARKER).write_text("test truth only", encoding="utf-8"),
    ),
    "headers from a clean-room repository": (
        CLEAN_ROOM,
        lambda r: (_marked(r.parent / "truth"),
                   _project(lambda p: p.update(header_roots=["../truth"]))(r)),
    ),
    "library of a clean-room repository's name": (
        CLEAN_ROOM, _project(lambda p: p.update(sdk_libraries=[f"../{_ANY_REPO}/lib"])),
    ),
    "matched source in a clean-room repository": (CLEAN_ROOM, _outside_source),
    "matched source that includes a clean-room header": (
        CLEAN_ROOM, lambda r: add_match(r, FIRST, f'#include "../{_ANY_REPO}/a.h"\n{SOURCE}'),
    ),
    "clean-room copy among the artifacts": (
        CLEAN_ROOM, lambda r: _marked(r / ".work" / "onboard" / "library" / "copy"),
    ),
    "claim from a clean-room symbol map": (
        CLEAN_ROOM,
        _artifact("provenance", lambda d: d["claims"][0].update(source=f"D:/{_ANY_REPO}/a.map")),
    ),
    "settings that name a clean-room repository": (
        CLEAN_ROOM,
        lambda r: write_json(r / "machines.local.json", {"machines": [{"x": f"D:/{_ANY_REPO}/x"}]}),
    ),
}  # fmt: skip


def _only_project(root: Path) -> None:
    for path in (*(root / name for name, _ in DOCUMENTS.values()), ledger_path(root)):
        path.unlink(missing_ok=True)


CONTROLS: Mapping[str, Callable[[Path], object]] = {
    "sound workspace": lambda root: None,
    "workspace with nothing but a project": _only_project,
    "Mode B with its reason in the ledger": lambda root: record_entry(
        root, "?Eat@Hut@@QAEXXZ", LedgerEntry("MODE_B_CAPPED", reason="no compiler here for V2")
    ),
    "Mode B with its proven blocker on record": _mode_b("src/Fry.cpp"),
    "match in Mode B": lambda root: add_match(root, CAPPED, "void Pen::Log(const char* s, ...) {}\n"),
    "made-up names in Mode B": lambda root: add_match(root, CAPPED, "int f(int param_1);\n"),
    "real names that look made up": lambda root: add_match(
        root, FIRST, "int data_face, sub_total, param_count;\n"
    ),
    "made-up name in a text and a comment": lambda root: add_match(
        root, FIRST, 'const char* s = "sub_401000"; /* fn_1_2A40 */\n'
    ),
    "functions that did not match": lambda root: (
        record_entry(root, "?Eat@Hut@@QAEXXZ", LedgerEntry("UNMATCHED", 0.5)),
        record_entry(root, "?Nap@Hut@@QAEXXZ", LedgerEntry("TAMPER", reason="check.py changed")),
    ),
    "function named like a clean-room repository": lambda root: add_match(
        root, f"Hut::{_ANY_REPO}", "int f() { return 2; }\n"
    ),
    "program without a sha1": _project(lambda p: p["builds"][0]["binaries"][0].pop("sha1")),
}


def refused_as(project_json: Path) -> frozenset[str]:
    """The kinds of errors that the audit finds; none for a sound workspace."""
    try:
        report: AuditReport = audit_workspace(project_json)
    except CleanRoomViolation:
        return frozenset({CLEAN_ROOM})
    return report.codes


def run_plants() -> PlantReport:
    faults, controls = {}, {}
    with short_temp_dir("audit plants") as folder:
        for index, (name, (code, plant)) in enumerate(FAULTS.items()):
            project = small_workspace(folder / f"f{index}" / "ws")
            plant(project.parent)
            faults[name] = code not in refused_as(project)
        for index, (name, prepare) in enumerate(CONTROLS.items()):
            project = small_workspace(folder / f"c{index}" / "ws")
            prepare(project.parent)
            controls[name] = not refused_as(project)
    return judge_plants(faults, controls)
