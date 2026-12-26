"""Builds whose known functions `dp.py prepare` must not leave out without a word, for
`dp.py prepare --plant`."""
from __future__ import annotations

import json
from pathlib import Path

from core.onboard import open_workspace
from core.prepare_inputs import load_programs
from core.stamp import short_temp_dir
from symbols.function_ranges import LostFunctionsError
from symbols.plant_report import PlantReport, judge_plants
from symbols.range_plants import CODE_FLAGS, SIZES, program

_NO_CODE = program(name="plain", entry=None)  # the functions lie in a section of data
_NAMES = {va: f"?F{index}@Die@@QAEXXZ" for index, va in enumerate(SIZES)}


def _load(folder: Path, data: bytes, role: str = "target") -> tuple[list[int], list[str]]:
    """How many functions each program gives, and the warnings. The second build has `data`."""
    builds, symbols = [], {}
    rows = [f"{name} = .text:0x{va:08X}; // type:function size:0x{SIZES[va]:X}\n"
            for va, name in _NAMES.items()]  # fmt: skip
    (folder / "symbols.txt").write_text("".join(rows), encoding="utf-8")
    for build, content, its_role in (("V1", program(CODE_FLAGS), "target"), ("V2", data, role)):
        (folder / f"{build}.exe").write_bytes(content)
        builds.append({
            "id": build, "role": its_role, "format": "pe", "arch": "x86_32",
            "binaries": [{"name": "game.exe", "path": f"{build}.exe"}],
            "symbols_hint": "symbols.txt",
        })  # fmt: skip
        names = [{"symbol_id": f"0x{va:08X}", "name": name} for va, name in _NAMES.items()]
        symbols[build] = {"names": names}
    project = {
        "schema": "decompile-pipeline-project/1", "name": "planted", "adapter": "planted",
        "primary_build": "V1", "builds": builds,
    }  # fmt: skip
    (folder / "project.json").write_text(json.dumps(project), encoding="utf-8")
    warnings: list[str] = []
    found = load_programs(open_workspace(folder / "project.json"), {"builds": symbols}, warnings)
    return [len(p.functions) for p in found], warnings


def _is_silent(folder: Path, data: bytes) -> bool:
    try:
        _load(folder, data)
    except LostFunctionsError as error:
        return "V2" not in str(error)  # it has to say which program
    return True


def run_input_plants() -> PlantReport:
    every = [len(SIZES)] * 2
    with short_temp_dir("input-plants") as folder:
        faults = {
            "a target without code whose functions are lost": _is_silent(folder, _NO_CODE),
            "a target whose functions are lost beside other code": _is_silent(
                folder, program(extra=CODE_FLAGS)
            ),
        }
        lost, warnings = _load(folder, _NO_CODE, "reference")
        controls = {
            "a target with flagged code": _load(folder, program(CODE_FLAGS)) == (every, []),
            "a target whose .text has no code flag": _load(folder, program()) == (every, []),
            "a reference without code is left out with a warning": lost == every[:1]
            and len(warnings) == 1 and warnings[0].startswith("V2: "),
        }  # fmt: skip
    return judge_plants(faults, controls)
