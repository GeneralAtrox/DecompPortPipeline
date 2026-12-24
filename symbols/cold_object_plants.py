"""Wrong answers about objects that a constructor makes where they are passed, asked of
`cold_object_shapes`, and about callees behind a pointer that take a `double` off.

Each fault was given once for this program. What was right all along, in one of the two builds or in both,
is a control. The programs are only read.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_call_plants import _errors, _have
from symbols.cold_object_shapes import build_objects_in_place
from symbols.cold_shape_plants import Results
from symbols.cold_sigs import CDECL, THISCALL
from symbols.cold_types import _Recovery, recover_cold_program

_FAULTS = {  # what was wrong in both builds: bytes of arguments, all `__cdecl`
    "an object made without arguments is none": {"TakeDefaultNonTriv": 12},
    "a small one is none": {"TakeHandleDefault": 4},
    "room for a small one is a use of ecx": {"PassHandleDefault": 0},
    "so is that for a small local": {"KeepLocalHandle": 0},
    "so is room in the middle of a function": {"PassHandleMidDef": 0},
    "the second object in the same room is no argument": {"TakeNonTrivIg2": 12},
    "an object over earlier arguments is none": {"TakeNonTrivReuse": 12},
    "one that is made without arguments is none": {"TakeNonTrivReuseDef": 12},
    "only the new room of an object is an argument": {"TakeNonTrivPartial": 12},
    "only that of one made without arguments is": {"TakeNonTrivPartDef": 12},
    "a small object over an earlier argument is none": {"TakeHandleReuse": 4},
    "a small one made without arguments is none": {"TakeHandleReuseDef": 4},
    "a callee before such an object has what is taken off only": {"Skip4": 16, "Skip4b": 16},
    "an object of which one field is set is only that field": {"TakeLoose": 12},
    "an object of eight bytes where a function begins is none": {"TakePairOpen": 8},
    "an object behind two calls is none": {"TakeAfterTwo": 4},
    "one before a double in the same room is none": {"TakeThenWide": 12},
    "one before a branch is none": {"TakeBranch": 12},
    "two objects and what lies between them lack a dword": {"TakeThree": 20},
    "an object that an import makes is none": {"TakeFar": 12},
    "a small one that an import makes is none": {"TakeFarSmall": 4},
    "room for it is a use of ecx": {"PassFarSmall": 0, "PassFarMid": 0},
    "one that an import makes over earlier arguments is none": {"TakeFarReuse": 12},
    "one that it makes over some of them is none": {"TakeFarOver": 12, "Skip4c": 16},
}
_ONLY_SMALL = {  # wrong in the smaller code only, where `push ecx` makes the room or a load comes later
    "an object made from the result of a call is no argument": {"TakeMixed": 16},
    "room for a copied small object is a use of ecx": {"PassHandleMid": 0},
    "room for an object of eight bytes is": {"PassPairOpen": 0, "PassPairMid": 0, "PassPairCopy": 0},
    "room for one with a base is": {"PassDerived": 0},
    "an object next to an ignored argument has only the new room": {"TakeNonTrivPartStub": 12},
    "one that an import makes there has": {"TakeFarPartial": 12},
}
_CONTROLS = {
    "locals are no arguments": {"Idle": 0, "KeepLocalDefault": 0},
    "objects in new room": {
        "TakeHandleMid": 4, "TakeHandleMidDef": 4, "TakeNonTrivMidDef": 12, "TakeNonTrivStub1": 12,
        "TakePairMid": 8, "TakePairCopy": 8, "TakeLate": 16, "TakeDerived": 8, "TakeFarMid": 4, "TakeUser": 8,
    },
    "objects over some earlier arguments": {"TakeHandleOver": 4, "TakeNonTrivOver": 12, "TakeTwoObj": 16},
    "the callees around": {
        "Keep": 4, "Skip3": 12, "Skip3b": 12, "NumK": 4, "One": 4, "Two": 4, "WideTake": 8, "AfterLoose": 4,
    },
    "the callers": {
        "PassDefaultNonTriv": 0, "PassNonTrivMidDef": 0, "PassTwice": 0, "PassReuse": 4, "PassPartial": 4,
        "PassHandleReuse": 4, "PassHandleReuseDef": 4, "PassReuseDef": 4, "PassPartDef": 4, "PassLate": 4,
        "PassHandleOver": 4, "PassNonTrivOver": 4, "PassPartStub": 4, "PassLoose": 4, "PassTwoObj": 4,
        "PassAfterTwo": 4, "PassThenWide": 4, "PassBranch": 4, "PassMixed": 8, "PassThree": 4, "PassFar": 0,
        "PassFarReuse": 4, "PassFarPartial": 4, "PassFarOver": 4,
    },
}  # fmt: skip


def plant_objects(folder: Path) -> Results:
    folder = folder / "objects_in_place"
    folder.mkdir()
    runs = [_plant_build(folder, is_small) for is_small in (False, True)]
    faults, controls = ({k: v for run in runs for k, v in run[n].items()} for n in (0, 1))
    return faults, controls


def _plant_build(folder: Path, is_small: bool) -> Results:
    probe = build_objects_in_place(folder, is_small)
    program = recover_cold_program(probe.image)
    summaries = _Recovery(probe.image).summaries
    name = "small object program" if is_small else "object program in place"

    def is_right(sizes: dict[str, int]) -> bool:
        return _have(program, probe, CDECL, sizes)

    def keeps(caller: str) -> bool:
        return is_right({caller: 8}) and summaries[probe.names[caller]].argument_bytes == 8

    wide, loop = keeps("KeepWideThenDoubleFar"), keeps("PassZeroDoubleFarLoop")
    ignored = is_right({"KeepIg": 4})
    faults = {f"{name}: {what}": not is_right(sizes) for what, sizes in _FAULTS.items()}
    controls = {f"{name}: {what}": is_right(sizes) for what, sizes in _CONTROLS.items()} | {
        f"{name}: a method that passes itself next to an object": (
            _have(program, probe, THISCALL, {"Go@User": 0, "Then@User": 4})
        ),
        f"{name}: doubles for a pointer's callee": (
            keeps("PassDoubleFarLoop") and keeps("PassZeroDoubleFarTwice")
        ),
        f"{name}: the header compiles": _errors(folder / f"{name.replace(' ', '_')}_header", program) == 0,
    }
    for what, sizes in _ONLY_SMALL.items():
        if is_small:
            faults[f"{name}: {what}"] = not is_right(sizes)
        else:
            controls[f"{name}: not true that {what}"] = is_right(sizes)
    if is_small:
        faults[f"{name}: arguments are lost behind a double in a loop"] = not loop
        controls[f"{name}: a local double before a pointer's callee"] = wide
        controls[f"{name}: an ignored argument before an object"] = ignored
    else:
        faults[f"{name}: a local double is taken off by a pointer's callee"] = not wide
        faults[f"{name}: an ignored argument before an object is none"] = not ignored
        controls[f"{name}: a double for a pointer's callee in a loop"] = loop
    return faults, controls
