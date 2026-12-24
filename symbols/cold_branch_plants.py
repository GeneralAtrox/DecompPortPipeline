"""Wrong answers about what a branch hides from a look ahead, asked of `cold_branch_shapes`.

Each fault was given once for the build that it is asked of. What was right all along is a control. The
programs are only read.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_branch_shapes import build_branches
from symbols.cold_call_plants import _errors, _have
from symbols.cold_shape_plants import Results
from symbols.cold_sigs import CDECL, STDCALL, THISCALL
from symbols.cold_types import recover_cold_program

_FAULTS = {  # what was wrong in both builds: bytes of arguments, all `__cdecl`
    "a local that a plain store fills on one way is this": {"CorrelatedSpilled4": 4},
    "one that is a pointer is": {"SpilledPointer": 4},
    "a free function is a method, called behind a comparison of pointers": {"FreeReturnTriggered": 0},
    "one with an argument is": {"FreeIndexed": 4},
    "one that reads a local without a value is, and so is its caller": {"FreeEmpty": 0, "CallEmpty": 4},
    "a caller has an argument that a __stdcall callee took": {"CallerOfStdOuterBr": 8},
    "it has three of them": {"CallerOfStdOuterBr4": 8},
    "an argument is lost behind two calls through one pointer": {"TakeFarTwice": 8},
    "two are lost behind calls with a float": {"TakeThree": 12},
    "three are lost next to an object": {"TakeTwoLoose": 16},
}
_ONLY_SMALL = {
    "a local pointer that a callee fills on one way is this": {"CorrelatedPtrPair": 4},
    "one in a function without arguments is": {"PtrPairZero": 0},
    "an argument is lost behind a call inside, before a branch": {"TakeOuterTwo": 8},
    "one is lost before a loop": {"TakeLoop": 8},
    "an object is lost behind a call through a pointer": {"TakeIntLooseNoLocal": 12},
}
_CONTROLS = {
    "free functions": {"FreeEither": 0, "FreePlain": 0, "Fill": 4, "FillPtrPair": 4, "SinkInt": 4},
    "callers": {
        "CallTriggered": 4, "CallEither": 4, "CallIndexed": 4, "CallPlain": 4, "CallUse": 4, "CallUseThen": 4,
        "CallUseWith": 4, "PassOuterTwo": 8, "PassOuterHalf": 8, "PassFarTwice": 8, "PassThree": 8,
        "PassLoop": 8, "PassIntLooseNoLocal": 4, "PassTwoLoose": 4, "LocalFar": 4, "LocalFarC": 4,
    },
    "callees": {"TakeOuterHalf": 8, "TakeIntLooseC": 12, "TakeIntHandle": 8, "TakeTriggered": 8, "NumFarC": 4},
}  # fmt: skip
_KEEPERS = {"KeepBranch@Keeper": 4, "KeepSpilled@Keeper": 4, "KeepWalk@Keeper": 0, "KeepPair@Keeper": 4}
_CHECKED = {"Use@Checked": 0, "UseThen@Checked": 0, "UseWith@Checked": 4}
_COM = ("SoloCom2", "SoloComMade", "SoloComLocal")
_METHODS = ("SoloFactory", "SoloWrites", "SoloSilent")


def plant_branches(folder: Path) -> Results:
    folder = folder / "branches"
    folder.mkdir()
    runs = [_plant_build(folder, is_small) for is_small in (False, True)]
    faults, controls = ({k: v for run in runs for k, v in run[n].items()} for n in (0, 1))
    return faults, controls


def _plant_build(folder: Path, is_small: bool) -> Results:
    probe = build_branches(folder, is_small)
    program = recover_cold_program(probe.image)
    name = "small branch program" if is_small else "branch program"
    tables = {table.va for one in program.classes for table in one.tables}
    wrong, right = (_ONLY_SMALL, {}) if is_small else ({}, _ONLY_SMALL)
    faults = {f"{name}: {what}": not _have(program, probe, CDECL, sizes)
              for what, sizes in (_FAULTS | wrong).items()} | {
        f"{name}: a method that is called behind a check for NULL is a free function": (
            not _have(program, probe, THISCALL, _CHECKED)
        ),
        f"{name}: a table with one COM method is none": probe.names["?_7NearCom"] not in tables,
    }  # fmt: skip
    controls = {f"{name}: {what}": _have(program, probe, CDECL, sizes) for what, sizes in _CONTROLS.items()} | {
        f"{name}: not true that {what}": _have(program, probe, CDECL, sizes) for what, sizes in right.items()
    } | {
        f"{name}: methods with such locals": _have(program, probe, THISCALL, _KEEPERS),
        f"{name}: a COM method that is called directly too": (
            _have(program, probe, STDCALL, {"Notify@NearCom": 8})
        ),
        f"{name}: a method that is": _have(program, probe, THISCALL, {"Go@NearFactory": 4}),
        f"{name}: its table": probe.names["?_7NearFactory"] in tables,
        f"{name}: callees that clean up": _have(program, probe, STDCALL, {
            "StdOuterBr": 12, "StdOuterBr4": 20, "StdOuterHalf": 12, "StdOuterTwo": 8,
        }),
        f"{name}: a table of functions that clean up nothing is no vtable": (
            probe.names["run_table"] not in tables
        ),
        f"{name}: the header compiles": _errors(folder / f"{name.replace(' ', '_')}_header", program) == 0,
    }  # fmt: skip
    if not is_small:  # with /O1 a function that only a vtable leads to is on no boundary, and not found
        faults |= {f"{name}: the table of {one} is none": probe.names[f"?_7{one}"] not in tables
                   for one in _COM + _METHODS}  # fmt: skip
        faults |= {f"{name}: the method of {one} is __stdcall": (
            not _have(program, probe, THISCALL, {f"Go@{one}": 4})
        ) for one in _METHODS}  # fmt: skip
        controls |= {f"{name}: the method of {one} has its object on the stack": (
            _have(program, probe, STDCALL, {f"Notify@{one}": 8})
        ) for one in _COM}  # fmt: skip
    return faults, controls
