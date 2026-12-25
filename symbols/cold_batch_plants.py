"""Wrong answers about objects that are compared, and callees with one clean-up behind several calls, asked of
`cold_batch_shapes`.

Each fault was given once for the build that it is asked of. What was right all along is a control. The
programs are only read.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_batch_shapes import build_batches
from symbols.cold_branch_plants import _errors, _have
from symbols.cold_fixtures import Probe
from symbols.cold_model import ColdProgram
from symbols.cold_shape_plants import Results
from symbols.cold_sigs import CDECL, THISCALL
from symbols.cold_types import recover_cold_program

_CALLEES = {  # what was wrong in both builds: bytes of arguments, all `__cdecl`
    "an import in a register leaves its arguments to an outer call": {"TakeImport": 4},
    "one with one clean-up for three calls does": {"TakeMany": 4},
    "a pointer with one clean-up for two calls does": {"TakeBatch": 4},
    "one that a function is cleaned up together with does": {"TakeKnown": 4},
    "two pointers that are called in turn do": {"TakeTurns": 4},
    "one that is cleaned up on both sides of a branch does": {"TakeSides": 4},
    "a pointer in a register is another one for each call": {"TakePairs": 8},
    "a small number that a register gets is an argument": {"TakeSmall": 8},
}
_FIELDS = {  # the same for fields of `OuterGuarded`, that are pointers
    4: "a pointer that is checked and compared",
    8: "one that a virtual function is called with",
    12: "one that is compared before it is checked",
    16: "one with a call on the other way too",
}
_CONTROLS = {
    "a __stdcall pointer behind a function that is cleaned up": {"TakeAfter": 8, "TakeWide": 4},
    "one behind a __cdecl pointer that leaves more": {"TakeMixed": 8, "TakeNext": 4},
    "one behind a __cdecl pointer that leaves as much": {"TakeEqual": 8},
    "one that is called through a register": {"TakeTwice": 8, "TakeCopied": 8},
    "callers": {
        "PassImport": 8, "PassMany": 8, "PassBatch": 8, "PassKnown": 8, "PassTurns": 8, "PassSides": 8,
        "PassAfter": 8, "PassMixed": 8, "PassNext": 8, "PassEqual": 8, "PassSame": 4, "PassWide": 8,
        "PassTwice": 8, "PassPairs": 8, "PassCopied": 8, "PassSmall": 8, "CallVirtSame": 0, "SinkInt": 4, "FreeNow": 0,
    },
}  # fmt: skip


def plant_batches(folder: Path) -> Results:
    folder = folder / "batches"
    folder.mkdir()
    runs = [_plant_build(folder, is_small) for is_small in (False, True)]
    faults, controls = ({k: v for run in runs for k, v in run[n].items()} for n in (0, 1))
    return faults, controls


def _plant_build(folder: Path, is_small: bool) -> Results:
    probe = build_batches(folder, is_small)
    program = recover_cold_program(probe.image)
    name = "small batch program" if is_small else "batch program"
    guarded, hooked = _fields(program, probe, "OuterGuarded"), _fields(program, probe, "Hooked")
    faults = {f"{name}: {what}": not _have(program, probe, CDECL, sizes) for what, sizes in _CALLEES.items()} | {
        f"{name}: {what} is a number": guarded.get(at) != "void*" for at, what in _FIELDS.items()
    } | {f"{name}: a number that is checked before a call through a field is a pointer": hooked.get(8) == "void*"}
    controls = {f"{name}: {what}": _have(program, probe, CDECL, sizes) for what, sizes in _CONTROLS.items()} | {
        f"{name}: a pointer that has to differ from another one": guarded.get(20) == "void*",
        f"{name}: a number that is checked and compared": guarded.get(24) == "uint32_t",
        f"{name}: a pointer to a function in a field": hooked.get(4) == "void*",
        f"{name}: the header compiles": _errors(folder / f"{name.replace(' ', '_')}_header", program) == 0,
    }
    if not is_small:  # with /O1 a function that only a vtable leads to is on no boundary, and not found
        tables = {table.va for one in program.classes for table in one.tables}
        faults[f"{name}: the table of a class with one such method is none"] = probe.names["?_7VirtChild"] not in tables
        faults[f"{name}: its method is __stdcall"] = not _have(program, probe, THISCALL, {"Go@VirtChild": 4})
    return faults, controls


def _fields(program: ColdProgram, probe: Probe, owner: str) -> dict[int, str]:
    """The types of a class by their offsets, none if it is not found."""
    classes = {table.va: one for one in program.classes for table in one.tables}
    found = classes.get(probe.names[f"?_7{owner}"])
    return {field.offset: field.type_name for field in found.fields} if found else {}
