"""Planted faults in what `dp.py prepare` is asked for and in the memory that the host has left.

A wrong name has to be told at once and a host without room has to be refused, both before a program is
read and before anything is written. No tool is run: the stand-in for Zword is only a name on disk.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import time
from pathlib import Path
from typing import NamedTuple
from unittest.mock import patch

from core.broker import AnalysisBroker
from core.headers.snapshot import create_snapshot
from core.onboard.prepare import OUTPUT, prepare, run_prepare
from core.ram_brake import RamBrake
from core.stamp import short_temp_dir

_LIMIT_S = 0.05  # for an answer that takes no reading of programs
_WRITE = 0o600


class _Run(NamedTuple):
    code: int
    text: str
    seconds: float
    brokers: int  # how often one was asked for
    admissions: int
    has_store: bool


def _workspace(root: Path, **changes: object) -> Path:
    """A project whose files are all there. The program has another hash than the project gives, so
    that a reading of it shows. `changes` are other values of its one build, or of the project."""
    root.mkdir()
    for name in ("game.exe", "zword.exe", "game.txt", "sdk.lib"):
        (root / name).write_bytes(b"never run")
    build = {
        "id": "V1", "role": "target", "format": "pe_coff", "arch": "x86_32", "symbols_hint": "game.txt",
        "binaries": [{"name": "game.exe", "path": "game.exe", "sha1": "0" * 40}],
    }  # fmt: skip
    build |= {key: value for key, value in changes.items() if key in build}
    path = root / "project.json"
    path.write_text(json.dumps({
        "schema": "decompile-pipeline-project/1", "name": "made", "adapter": "made", "primary_build": "V1",
        "builds": [build], "sdk_libraries": changes.get("sdk_libraries", ["sdk.lib"]),
    }), encoding="utf-8")  # fmt: skip
    return path


def _run(project: Path, *readings: float, wave: str | None = None) -> _Run:
    """`prepare` while the host's RAM gives these readings, the last of them from then on. Without
    any there is no Zword."""
    root, values, asked = project.parent, iter(readings), []

    def sample() -> float:
        asked.append("sample")
        return next(values, readings[-1])

    def broker(store: Path, ghidra: bool) -> AnalysisBroker | None:
        asked.append("broker")
        if not readings:
            return None
        brake = RamBrake(85, sample, timeout_s=0.02, first_delay_s=0.001, max_delay_s=0.005)
        return AnalysisBroker(
            store, zword_path=root / "zword.exe", ghidra_path=None, ram_brake=brake, tool_roots=(root,)
        )

    started = time.perf_counter()
    with contextlib.redirect_stderr(io.StringIO()) as shown:
        code = run_prepare(str(project), None, wave, True, broker_factory=broker)
    seconds = time.perf_counter() - started
    has_store = (root / ".work" / "broker").exists()
    return _Run(code, shown.getvalue(), seconds, asked.count("broker"), asked.count("sample"), has_store)


def _is_told_at_once(project: Path, text: str, wave: str | None = None) -> bool:
    """Best of three, as a busy machine may stop any one of them."""
    runs = [_run(project, 99.0, wave=wave) for _ in range(3)]
    is_right = all(
        one.code == 2 and text in one.text and not (one.brokers or one.admissions or one.has_store)
        for one in runs
    )
    return is_right and min(one.seconds for one in runs) < _LIMIT_S


def _reads_programs(project: Path, *readings: float, wave: str | None = None) -> bool:
    run = _run(project, *readings, wave=wave)
    return run.code == 2 and "another sha1" in run.text


def _frozen(project: Path) -> Path:
    headers = project.parent / "include"
    headers.mkdir()
    (headers / "a.h").write_text("struct A { int n; };\n", encoding="utf-8")
    return create_snapshot(project.parent, "wave-001", [headers], [])


def _waves(root: Path) -> list[bool]:
    project = _workspace(root)
    names = {"../..": "no plain name", "": "no plain name", "C:/x": "no plain name", "wave-009": "wave-009"}
    found = [_is_told_at_once(project, text, wave) for wave, text in names.items()]
    header = next(path for path in (_frozen(project) / "headers").rglob("a.h"))
    os.chmod(header, _WRITE)
    header.write_text("struct A { char n; };\n", encoding="utf-8")
    return [*found, _is_told_at_once(project, "headers were changed", "wave-001")]


def _missing(root: Path) -> list[bool]:
    program = [{"name": "game.exe", "path": "absent.exe"}]
    second = [{"name": "game.exe", "path": "game.exe"}, *({**one, "name": "b"} for one in program)]
    faults = {
        "absent.exe": {"binaries": program}, "no file absent.exe": {"binaries": second},
        "absent.txt": {"symbols_hint": "absent.txt"}, "absent.lib": {"sdk_libraries": ["sdk.lib", "absent.lib"]},
    }  # fmt: skip
    return [
        _is_told_at_once(_workspace(root / str(number), **changes), text)
        for number, (text, changes) in enumerate(faults.items())
    ]


def _full_host(root: Path) -> list[bool]:
    """No program is read, and nothing is left behind."""
    run = _run(_workspace(root), 99.0)
    is_told = run.code == 4 and "host RAM at 99.0%" in run.text and "sha1" not in run.text
    return [is_told, not run.has_store and not (root / ".work").exists()]


def prepare_faults() -> dict[str, list[bool]]:
    with short_temp_dir("prepare-plants") as root:
        (root / "missing").mkdir()
        return {
            "RAM above the brake before programs are read": _full_host(root / "full"),
            "wave that cannot be used": _waves(root / "waves"),
            "file of the project that is not there": _missing(root / "missing"),
        }


def prepare_controls() -> dict[str, bool]:
    with short_temp_dir("prepare-controls") as root:
        frozen = _workspace(root / "frozen")
        _frozen(frozen)
        return {
            "prepare goes on with room": _reads_programs(_workspace(root / "room"), 40.0),
            "prepare goes on once there is room": _reads_programs(_workspace(root / "later"), 92.0, 90.0, 40.0),
            "prepare without Zword needs no room": _reads_programs(_workspace(root / "none")),
            "prepare goes on with an intact wave": _reads_programs(frozen, 40.0, wave="wave-001"),
        }


def scoped_plants():
    """An SDK and two references. The first has no name for the requested function."""
    from core.filelock import read_json, write_json
    from core.onboard.input_plants import SIZES, _CODE, _name, _workspace as made
    from core.onboard.onboard import ingest, open_workspace
    from core.onboard.symbols import _Unifier, unify
    from core.onboard.prepare_inputs import current_symbols, unit_manifest
    from core.wave.project import load_wave
    from symbols.plant_report import judge_plants

    with short_temp_dir("scoped-prepare") as root:
        builds = {"V1": (_CODE, "target"), "R1": (_CODE, "reference"), "R2": (_CODE, "reference")}
        project = made(root, builds, SIZES).project_path
        write_json(project, dict(read_json(project), sdk_libraries=["sdk"]))
        (root / "sdk").mkdir()
        lib = root / "sdk" / "sample.lib"
        lib.write_bytes(b"!<arch>\n" + bytes(19) + b"A")
        workspace = open_workspace(root)
        key = ingest(workspace)[0]["key"]
        symbols = unify(workspace, key)
        first = symbols["builds"]["R1"]
        first["names"] = [row for row in first["names"] if row["name"] != _name(0)]
        write_json(workspace.output / "symbols.json", symbols)
        folder = root / OUTPUT
        with patch.object(_Unifier, "cross_build", autospec=True) as cross:
            summary = prepare(root, "Die", ghidra=False, broker_factory=lambda *_: None)
            _, specs, _ = load_wave(root, "Die")
            faults = {
                "a fresh SDK causes another cross-build sweep": cross.called,
                "a scoped prepare rewrites global output": any(
                    (folder / name).exists() for name in ("clusters.json", "index.json")
                ),
                "later reference missed": "R2" not in specs[_name(0)].dossier,
            }
            controls = {
                "directory resolves to project": workspace.project_path == project,
                "unit has its own packets": unit_manifest(folder, "Die").is_file()
                and summary["functions"] == len(specs) == len(SIZES),
                "first reference still wins": "R1" in specs[_name(1)].dossier,
                "later disassembly available": bool(specs[_name(0)].reference),
            }
            old = lib.stat()
            lib.write_bytes(b"!<arch>\n" + bytes(20))
            os.utime(lib, ns=(old.st_atime_ns, old.st_mtime_ns))
            current_symbols(workspace, key)
            faults["same-size SDK edit kept old names"] = not cross.called
        manifest = unit_manifest(folder, "Die")
        stale = read_json(manifest)
        prepare(root, None, ghidra=False, broker_factory=lambda *_: None)
        faults["full prepare retained a unit index"] = manifest.exists()
        controls["full prepare refreshes the unit"] = len(load_wave(root, "Die")[1]) == len(SIZES)
        write_json(manifest, stale)
        try:
            loaded = load_wave(root, "Die")[1]
        except ValueError:
            loaded = {}
        faults["stale unit hid the refreshed SDK"] = len(loaded) != len(SIZES)
        return judge_plants(faults, controls)
