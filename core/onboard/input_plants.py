"""Builds whose known functions `dp.py prepare` and `dp.py onboard` must not leave out without a
word, for `dp.py prepare --plant`."""
from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from core.onboard.onboard import Workspace, open_workspace
from core.onboard.symbols import unify
from core.onboard.prepare_inputs import load_programs
from core.stamp import short_temp_dir
from symbols.function_ranges import LostFunctionsError
from symbols.plant_report import PlantReport, judge_plants
from symbols.range_plants import CODE_FLAGS, LABEL, SIZES, program

Rows = Mapping[int, int | None]  # the size that the symbols give each function, if any

_CODE = program(CODE_FLAGS)
_NO_CODE = program(name="plain", entry=None)  # the functions lie in a section of data
_UNSIZED = dict.fromkeys(SIZES)
_IN_THE_MIDDLE = {va + LABEL: None for va in SIZES}  # no function is found there
_LOST = "its functions could not be read: none of its"


def _workspace(folder: Path, programs: Mapping[str, tuple[bytes, str]], rows: Rows) -> Workspace:
    """A project of these builds, each (content, role). All have the same symbols."""
    lines = []
    for index, (va, size) in enumerate(rows.items()):
        note = "" if size is None else f" size:0x{size:X}"
        lines.append(f"{_name(index)} = .text:0x{va:08X}; // type:function{note}\n")
    (folder / "symbols.txt").write_text("".join(lines), encoding="utf-8")
    builds = []
    for build, (content, role) in programs.items():
        (folder / f"{build}.exe").write_bytes(content)
        builds.append({
            "id": build, "role": role, "format": "pe", "arch": "x86_32",
            "binaries": [{"name": "game.exe", "path": f"{build}.exe"}],
            "symbols_hint": "symbols.txt",
        })  # fmt: skip
    project = {
        "schema": "decompile-pipeline-project/1", "name": "planted", "adapter": "planted",
        "primary_build": builds[0]["id"], "builds": builds,
    }  # fmt: skip
    (folder / "project.json").write_text(json.dumps(project), encoding="utf-8")
    return open_workspace(folder / "project.json")


def _name(index: int) -> str:
    return f"?F{index}@Die@@QAEXXZ"


def _load(
    folder: Path, data: bytes, role: str = "target", rows: Rows = SIZES
) -> tuple[list[int], list[str]]:
    """How many functions each program gives, and the warnings. The second build has `data`."""
    workspace = _workspace(folder, {"V1": (_CODE, "target"), "V2": (data, role)}, rows)
    names = [{"symbol_id": f"0x{va:08X}", "name": _name(i)} for i, va in enumerate(rows)]
    warnings: list[str] = []
    symbols = {"builds": {build: {"names": names} for build in ("V1", "V2")}}
    found = load_programs(workspace, symbols, warnings)
    return [len(p.functions) for p in found], warnings


def _is_silent(folder: Path, data: bytes, rows: Rows = SIZES) -> bool:
    try:
        _load(folder, data, rows=rows)
    except LostFunctionsError as error:
        return "V2" not in str(error)  # it has to say which program
    return True


def _told_of(folder: Path, *programs: bytes, rows: Rows = SIZES) -> list[str]:
    """The builds, from V1 on, of whose lost functions `dp.py onboard` warns, once for each time."""
    builds = {f"V{number}": (data, "target") for number, data in enumerate(programs, 1)}
    warnings = unify(_workspace(folder, builds, rows), "planted")["warnings"]
    return [text.partition(":")[0] for text in warnings if _LOST in text]


def run_input_plants() -> PlantReport:
    every = [len(SIZES)] * 2
    beside = program(extra=CODE_FLAGS)
    with short_temp_dir("input-plants") as folder:
        faults = {
            "a target without code whose functions are lost": _is_silent(folder, _NO_CODE),
            "a target whose functions are lost beside other code": _is_silent(folder, beside),
            "a target without code whose lost functions have no size": _is_silent(
                folder, _NO_CODE, _UNSIZED
            ),
            "lost functions without a size beside other code": _is_silent(folder, beside, _UNSIZED),
            "functions without a size, none of them found": not _load(
                folder, _CODE, rows=_IN_THE_MIDDLE
            )[1],
            "one build whose functions are lost": _told_of(folder, _NO_CODE) != ["V1"],
            "one build whose functions are lost beside other code": _told_of(folder, beside) != ["V1"],
            "one build whose lost functions have no size": _told_of(
                folder, _NO_CODE, rows=_UNSIZED
            ) != ["V1"],
            "one of two builds whose functions are lost": _told_of(folder, _CODE, _NO_CODE) != ["V2"],
        }  # fmt: skip
        lost, warnings = _load(folder, _NO_CODE, "reference")
        labelled = {**SIZES, **_IN_THE_MIDDLE}
        controls = {
            "a target with flagged code": _load(folder, _CODE) == (every, []),
            "a target whose .text has no code flag": _load(folder, program()) == (every, []),
            "a reference without code is left out with a warning": lost == every[:1]
            and len(warnings) == 1 and warnings[0].startswith("V2: "),
            "functions without a size": _load(folder, _CODE, rows=_UNSIZED) == (every, []),
            "labels without a size inside functions": _load(folder, _CODE, rows=labelled)
            == (every, []),
            "one build with flagged code": _told_of(folder, _CODE) == [],
            "one build whose .text has no code flag": _told_of(folder, program()) == [],
            "one build of functions without a size": _told_of(folder, _CODE, rows=_UNSIZED) == [],
            "two builds with code": _told_of(folder, _CODE, program()) == [],
        }  # fmt: skip
    return judge_plants(faults, controls)
