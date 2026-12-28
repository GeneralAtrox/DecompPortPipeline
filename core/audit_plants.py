"""Tampered workspaces that the audit must refuse, and sound ones that it must pass.

Each is made afresh from one sound workspace. A fault counts as refused only if the audit names it
by the right kind of error, so one that is refused by accident survives.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from core.audit import AuditReport, audit_workspace
from core.audit_fixture import (
    BUILD, CAPPED, FIRST, PROGRAM, SECOND, SOURCE, add_match, edit_artifact, edit_json, edit_ledger,
    edit_project, small_workspace,
)  # fmt: skip
from core.cleanroom import FORBIDDEN_REPOS, MARKER, CleanRoomViolation
from core.filelock import read_json, write_json
from core.wave.orch_support import ledger_path, record_entry
from core.wave.orch_types import LedgerEntry
from core.run_scope import own_key
from core.schema import FastVerifyResult
from core.stamp import short_temp_dir, slug
from core.wave.verdict_memo import VerdictMemo
from core.workspace_facts import DOCUMENTS
from modes.mode_b.object import BlockerProvenance
from modes.mode_b.records import SCHEMA, ModeBRecord, records_path
from modes.mode_c.records import record_mode_c
from symbols.plant_report import PlantReport, judge_plants

CLEAN_ROOM = "clean-room"
_NAMELESS = "int f(Hut* h, int param_1) { return sub_401000(h->field_0x14, param_1); }\n"
_MADE_UP, _FRIED = "sub_401000", "?Go@Fry@@QAEXXZ"
_ANY_REPO = min(FORBIDDEN_REPOS)


def _source_of(root: Path, name: str = FIRST) -> Path:
    return root / read_json(ledger_path(root))["functions"][name]["matched_source_path"]


def _marked(folder: Path) -> Path:
    folder.mkdir(parents=True)
    (folder / MARKER).write_text("test truth only", encoding="utf-8")
    return folder


def _outside_source(root: Path) -> None:
    file = _marked(root.parent / "truth") / "hut.cpp"
    file.write_text(SOURCE, encoding="utf-8")
    edit_ledger(lambda f: f[FIRST].update(matched_source_path=file.as_posix()))(root)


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


def _record(unit: str, *functions: str, **change: Any) -> ModeBRecord:
    given = {"kind": "link_order", "unit": unit, "reason": "the original has its .data before that of Hut.obj",
             "evidence": ("map: Fry.obj .data 0x8c1000, Hut.obj .data 0x8c1040",)} | change  # fmt: skip
    return ModeBRecord(BlockerProvenance(**given), {BUILD: functions})


def _excuse(unit: str, *functions: str, name: str = FIRST, **change: Any) -> Callable[[Path], None]:
    """Made-up names in the source of `name`, and a Mode B record that is meant to excuse them."""
    record = _record(unit, *functions, **change)

    def plant(root: Path) -> None:
        add_match(root, name, _NAMELESS)
        write_json(records_path(root), {"schema": SCHEMA, "units": {unit: record.to_json()}})

    return plant


def _forge(**change: Any) -> Callable[[Path], None]:
    """A project with builds V1 to V5, and the first function's ledger entry with this in it."""

    def plant(root: Path) -> None:
        more = lambda p: [p["builds"][0] | {"id": f"V{number}"} for number in range(2, 6)]  # noqa: E731
        edit_project(lambda p: p["builds"].extend(more(p)))(root)
        edit_ledger(lambda f: f[FIRST].update(change))(root)

    return plant


def _refile(build: str) -> Callable[[Path], None]:
    """The first function's V1 verdict, filed under another build that it then closes."""
    return edit_ledger(lambda f: f[FIRST].update(
        closed_builds=[build], verdict_keys={build: f[FIRST]["verdict_keys"][BUILD]}
    ))  # fmt: skip


def _refile_known(root: Path) -> None:
    _forge()(root)
    _refile("V2")(root)


def _share(*closed: str, damage: object = None) -> Callable[[Path], None]:
    """V1 and V2 were verified under one key, as builds with the same function are; the ledger
    closes `closed` with it."""

    def plant(root: Path) -> None:
        key = read_json(ledger_path(root))["functions"][FIRST]["verdict_keys"][BUILD]
        memo = root / "state" / "verdicts"
        VerdictMemo(memo).record(key, FastVerifyResult("V2", FIRST, True, True, True, 1.0, 9, 9))
        if damage is not None:
            edit_json(memo / f"{key[:2]}.json", lambda shard: shard[key].update(build_ids=damage))
        _forge(closed_builds=list(closed), verdict_keys=dict.fromkeys(closed, key))(root)

    return plant


def _two_programs(root: Path) -> None:
    """A build of two programs, whose verdicts name the one that holds the function."""
    build, digest = f"{BUILD}/{PROGRAM}", hashlib.sha1((root / PROGRAM).read_bytes()).hexdigest()
    (root / "help.dll").write_bytes((root / PROGRAM).read_bytes())
    more = {"name": "help.dll", "path": "help.dll", "sha1": digest}
    edit_project(lambda p: p["builds"][0]["binaries"].append(more))(root)
    for name in (FIRST, SECOND):
        key = read_json(ledger_path(root))["functions"][name]["verdict_keys"][BUILD]
        result = FastVerifyResult(build, name, True, True, True, 1.0, 9, 9)
        VerdictMemo(root / "state" / "verdicts").record(key, result)
        edit_ledger(lambda f: f[name].update(closed_builds=[build], verdict_keys={build: key}))(root)


def _mode_b(unit: str = "Fry.cpp", **change: Any) -> Callable[[Path], None]:
    """A Mode B record for a unit, and in that unit a function that a wave left to it."""
    record = _record(unit, _FRIED, **change)

    def plant(root: Path) -> None:
        units = lambda data: data["binaries"][0]["units"]  # noqa: E731
        edit_artifact("ingest", lambda d: units(d).update({"Fry.cpp": units(d)["Hut.cpp"]}))(root)
        (root / ".work/prepare/units" / slug("Fry.cpp") / slug(_FRIED)).mkdir(parents=True)
        write_json(records_path(root), {"schema": SCHEMA, "units": {unit: record.to_json()}})
        record_entry(root, _FRIED, LedgerEntry("MODE_B_CAPPED"))

    return plant


FAULTS: Mapping[str, tuple[str, Callable[[Path], object]]] = {
    "matched source with one bit changed": ("source-tampered", lambda r: _flip(r, _source_of(r))),
    "matched source gone": ("source-missing", lambda r: _source_of(r).unlink()),
    "another hash in the ledger": (
        "source-tampered", edit_ledger(lambda f: f[FIRST].update(source_sha256="0" * 64)),
    ),
    "match without a source": (
        "source-unnamed", edit_ledger(lambda f: f[FIRST].update(matched_source_path="")),
    ),
    "match without a verdict": ("verdict-missing", edit_ledger(lambda f: f[FIRST].pop("verdict_keys"))),
    "match with the verdict of another function": ("verdict-missing", edit_ledger(_swap_verdicts)),
    "match that the memo does not know": ("verdict-missing", _forget),
    "five closed builds with one verdict": (
        "verdict-builds", _forge(closed_builds=["V1", "V2", "V3", "V4", "V5"]),
    ),
    "closed build that has the verdict of another": (
        "verdict-builds", edit_ledger(lambda f: f[FIRST].update(closed_builds=["V9"])),
    ),
    "verdict under a build that the project does not have": ("verdict-builds", _refile("V9")),
    "PASS of another build of the project": ("verdict-builds", _refile_known),
    "third build under a key that two builds share": ("verdict-builds", _share("V1", "V2", "V3")),
    "unknown build under a key that two builds share": ("verdict-builds", _share("V1", "V9")),
    "shared key whose builds are a text": ("verdict-builds", _share("V1", damage="V1 V2")),
    "closed build named twice": ("verdict-builds", edit_ledger(lambda f: f[FIRST].update(closed_builds=["V1", "V1"]))),
    "remembered FAIL": ("memo-invalid", _remember("0f" * 32, "FAIL")),
    "PASS in the shard of another key": ("memo-invalid", _remember("ab" * 32, "PASS")),
    "match with a ratio below 1": (
        "match-incomplete", edit_ledger(lambda f: f[FIRST].update(match_ratio=0.99)),
    ),
    "ledger with an unknown outcome": (
        "damaged-artifact", edit_ledger(lambda f: f[FIRST].update(outcome="MATCHED")),
    ),
    "wrong sha1 in the project": (
        "binary-sha1", edit_project(lambda p: p["builds"][0]["binaries"][0].update(sha1="0" * 40)),
    ),
    "program with one bit changed": ("binary-sha1", lambda r: _flip(r, r / PROGRAM)),
    "program gone": ("binary-missing", lambda r: (r / PROGRAM).unlink()),
    "program without a sha1": ("no-sha1", edit_project(lambda p: p["builds"][0]["binaries"][0].pop("sha1"))),
    "changed program without a sha1": (
        "binary-changed",
        lambda r: (edit_project(lambda p: p["builds"][0]["binaries"][0].pop("sha1"))(r),
                   _flip(r, r / PROGRAM)),
    ),
    "Mode B with no reason": ("mode-b-ungrounded", edit_artifact("ingest", _blank_gap(None))),
    "Mode B with a blank reason": ("mode-b-ungrounded", edit_artifact("ingest", _blank_gap("  "))),
    "Mode B outcome that nothing blocks": (
        "mode-b-ungrounded", lambda r: record_entry(r, "?Eat@Hut@@QAEXXZ", LedgerEntry("MODE_B_CAPPED")),
    ),
    "Mode B outcome that only says what the last source did wrong": (
        "mode-b-ungrounded", lambda r: record_entry(
            r, "?Eat@Hut@@QAEXXZ", LedgerEntry("MODE_B_CAPPED", reason="last check: B1: compile error: C2065")),
    ),
    "Mode B as the default, with no blocker": (
        "mode-b-ungrounded", edit_project(lambda p: p.update(default_mode="mode_b")),
    ),
    "Mode B record without evidence": ("mode-b-ungrounded", _mode_b(evidence=())),
    "Mode B record with an unknown compiler": (
        "mode-b-ungrounded", _mode_b(kind="compiler_gap", reason="msvc6.0_special"),
    ),
    "Mode B record of another unit": ("mode-b-ungrounded", _mode_b("Pie.cpp")),
    "Mode B record whose reason is a shrug": ("mode-b-ungrounded", _mode_b(reason="could not be bothered")),
    "Mode B record whose evidence is junk": ("mode-b-ungrounded", _mode_b(evidence=("aaaaaaaaaaaaaaaa",))),
    "Mode B record without a function": ("mode-b-ungrounded", _excuse("Hut.cpp")),
    "Mode B record that lists another unit's function": ("mode-b-ungrounded", _excuse("Pie.cpp", FIRST)),
    "made-up names under a record that is a shrug": (
        "placeholder", _excuse("Hut.cpp", FIRST, reason="could not be bothered", evidence=("aaaaaaaaaaaaaaaa",)),
    ),
    "made-up names under a record of an unrelated unit": ("placeholder", _excuse("Pie.cpp", FIRST)),
    "made-up names in a function that the record does not list": ("placeholder", _excuse("Hut.cpp", SECOND)),
    "made-up names in a capped unit without a record": (
        "placeholder", lambda r: add_match(r, CAPPED, _NAMELESS),
    ),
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
    "claim of a made-up name": ("placeholder", edit_artifact("provenance", _placeholder_claim)),
    "made-up name in symbols.json": ("placeholder", edit_artifact("symbols", _placeholder_name)),
    "name that no claim gives": (
        "no-provenance", edit_artifact("provenance", lambda data: data["claims"].pop()),
    ),
    "project in a clean-room repository": (
        CLEAN_ROOM, lambda r: (r / MARKER).write_text("test truth only", encoding="utf-8"),
    ),
    "headers from a clean-room repository": (
        CLEAN_ROOM,
        lambda r: (_marked(r.parent / "truth"),
                   edit_project(lambda p: p.update(header_roots=["../truth"]))(r)),
    ),
    "library of a clean-room repository's name": (
        CLEAN_ROOM, edit_project(lambda p: p.update(sdk_libraries=[f"../{_ANY_REPO}/lib"])),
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
        edit_artifact("provenance", lambda d: d["claims"][0].update(source=f"D:/{_ANY_REPO}/a.map")),
    ),
    "settings that name a clean-room repository": (
        CLEAN_ROOM,
        lambda r: write_json(r / "machines.local.json", {"machines": [{"x": f"D:/{_ANY_REPO}/x"}]}),
    ),
    "Mode C claimed without state/mode_c.json": (
        "mode-c-missing",
        lambda r: record_entry(r, "?Ghost@Hut@@QAEXXZ", LedgerEntry("MODE_C_ACCEPTED", 0.5)),
    ),
    "Mode C function also marked exact-matched": (
        "mode-c-quarantine",
        lambda r: record_mode_c(r, FIRST, {
            "mode": "C", "behavioral_accepted": True, "function": FIRST, "arch": "x86_32",
            "engine": "box64", "blocks_hit": 2, "blocks_total": 2,
            "requested_vectors": {"dev": 48, "hidden": 48}, "mutants": {"m0": "killed"},
        }, b"int f(){return 1;}\n"),
    ),
}  # fmt: skip


def _only_project(root: Path) -> None:
    for path in (*(root / name for name, _ in DOCUMENTS.values()), ledger_path(root)):
        path.unlink(missing_ok=True)


def _all_five(root: Path) -> None:
    """A verdict of its own for each build, as a wave leaves them."""
    builds, keys = [f"V{number}" for number in range(1, 6)], {}
    for build in builds:
        keys[build] = hashlib.sha256(build.encode()).hexdigest()
        result = FastVerifyResult(build, FIRST, True, True, True, 1.0, 9, 9)
        VerdictMemo(root / "state" / "verdicts").record(keys[build], result)
    _forge(closed_builds=builds, verdict_keys=keys)(root)


CONTROLS: Mapping[str, Callable[[Path], object]] = {
    "sound workspace": lambda root: None,
    "workspace with nothing but a project": _only_project,
    "Mode B with its reason in the ledger": lambda root: record_entry(
        root, "?Eat@Hut@@QAEXXZ", LedgerEntry("MODE_B_CAPPED", reason="no compiler here for V2")
    ),
    "Mode B with its proven blocker on record": _mode_b("src/Fry.cpp"),
    "match in Mode B": lambda root: add_match(root, CAPPED, "void Pen::Log(const char* s, ...) {}\n"),
    "made-up names in a function that Mode B was proven for": _excuse("Pen.cpp", CAPPED, name=CAPPED),
    "match in all of five builds": _all_five,
    "two builds that share a verdict": _share("V1", "V2"),
    "build of two programs": _two_programs,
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
    "quarantined Mode C behavioral acceptance": lambda root: (
        record_mode_c(root, "?Behave@Hut@@QAEXXZ", {
            "mode": "C", "behavioral_accepted": True, "function": "?Behave@Hut@@QAEXXZ",
            "arch": "x86_32", "engine": "box64", "blocks_hit": 2, "blocks_total": 2,
            "requested_vectors": {"dev": 48, "hidden": 48}, "mutants": {"m0": "killed"},
        }, b"int behave(){return 1;}\n"),
        record_entry(root, "?Behave@Hut@@QAEXXZ", LedgerEntry("MODE_C_ACCEPTED", 0.6)),
    ),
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
    with short_temp_dir(own_key("audit plants")) as folder:
        for index, (name, (code, plant)) in enumerate(FAULTS.items()):
            project = small_workspace(folder / f"f{index}" / "ws")
            plant(project.parent)
            faults[name] = code not in refused_as(project)
        for index, (name, prepare) in enumerate(CONTROLS.items()):
            project = small_workspace(folder / f"c{index}" / "ws")
            prepare(project.parent)
            controls[name] = not refused_as(project)
    return judge_plants(faults, controls)
