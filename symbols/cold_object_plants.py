"""Wrong answers about objects that a constructor makes where they are passed, asked of
`cold_object_shapes`, and about callees behind a pointer that take a `double` off.

Each fault was given once for one of the two programs. What was right all along, in one of its two builds or
in both, is a control. The programs are only read.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_call_plants import _errors, _have
from symbols.cold_facts import object_bytes
from symbols.cold_object_shapes import build_held_objects, build_objects_in_place
from symbols.cold_shape_plants import Results, _class, _fields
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

_HELD_FAULTS = {  # of the second program, in both builds: an object that a callee returns
    "an object that a callee returns is no argument": {"TakeMade": 12, "TakeMadeMid": 12},
    "a small one is none": {"TakeMadeSmall": 4},
    "one over earlier arguments is none": {"TakeMadeOver": 12},
    "one over some of them is none": {"TakeMadePart": 12},
    "a small one over an earlier argument is none": {"TakeMadeSmallOver": 4},
    "two of them are none": {"TakeTwoMade": 16},
    "one before the object that passes it is none": {"TakeHand": 8},
    "room for a small one is a use of ecx": {"PassMadeSmall": 4, "PassHeldMade": 4, "PassMadeFloat": 4},
}
_HELD_ONLY_SMALL = {
    "an object over an earlier argument has only the new room": {"TakeMixedPart": 12},
    "one where a function begins has only half of it": {"TakePairOpen": 8, "TakePairFarOpen": 8},
    "one that a callee returns there has": {"TakeMadePair": 12},
    "room where a function begins is a use of ecx": {"PassPairOpen": 4},
    "so is room in the middle of it": {"PassPairMid": 4},
    "so is room behind a branch": {"PassPairBranch": 4},
    "so is room for two objects": {"PassPairs": 4},
    "so is room before a pointer's callee": {"PassPairFarOpen": 4, "PassPairFarMid": 4},
    "so is room for a returned object": {"PassMadePair": 4, "PassMadePairMid": 4, "PassMadeSmallMid": 4},
    "so is a local that a callee fills": {"LocalHandle": 0, "LocalFilled": 0, "LocalsFilled": 4},
}
_HELD_CONTROLS = {
    "objects made from the result of a call": {
        "TakeMixedMid": 12, "TakePairMid": 8, "TakePairReuse": 8, "TakePairBranch": 8, "TakePairNums": 12,
        "TakePairs": 16, "TakePairFarMid": 8,
    },
    "objects next to a returned one": {
        "TakeMadeSmallMid": 4, "TakeMadePairMid": 8, "TakeHeldMade": 12, "TakeMadeFloat": 8, "TakeTin": 8,
    },
    "the callees around": {
        "Keep": 4, "Skip2": 8, "Skip3": 12, "Sink": 4, "NumK": 4, "Fill": 4, "MakeNT": 4, "MakeHandle": 4,
        "MakePair": 8, "UseNT": 4, "Poke": 4,
    },
    "the callers": {
        "PassMixedPart": 4, "PassMixedMid": 4, "PassPairReuse": 4, "PassPairNums": 4, "PassMadePart": 4,
        "PassMadeSmallOver": 4,
    },
    "returned locals are no arguments": {"LocalMade": 0, "LocalMadeTwice": 0},
}  # fmt: skip
# What a pointer's callee took off, with other calls between it and the next such callee.
_FAR_ONLY_SMALL = {
    "a call that is cleaned up": ("FarKnown", "FarRelay"),
    "a small one, twice": ("FarOne",),
    "a callee that takes off its own": ("FarTakes",),
    "a pointer's callee that is cleaned up": ("FarCleaned",),
    "one that is cleaned up at the end": ("FarLast",),
    "three calls": ("FarBetween",),
}
_FAR_CONTROLS = {
    "a double that is taken off": ("FarPair", "FarTwice"),
    "a local double": ("LocalKnown", "LocalMany", "LocalPairs", "LocalCleaned", "LocalLast"),
}


def plant_objects(folder: Path) -> Results:
    folder = folder / "objects_in_place"
    folder.mkdir()
    runs = [plant(folder, is_small) for plant in (_plant_build, _plant_held) for is_small in (False, True)]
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


def _plant_held(folder: Path, is_small: bool) -> Results:
    probe = build_held_objects(folder, is_small)
    program = recover_cold_program(probe.image)
    summaries = _Recovery(probe.image).summaries
    name = "small held object program" if is_small else "held object program"

    def is_right(sizes: dict[str, int]) -> bool:
        return _have(program, probe, CDECL, sizes)

    def keeps(callers: tuple[str, ...]) -> bool:
        return all(is_right({one: 8}) and summaries[probe.names[one]].argument_bytes == 8 for one in callers)

    tiny = summaries[probe.names["Tin@User"]].calls[0].target
    faults = {f"{name}: {what}": not is_right(sizes) for what, sizes in _HELD_FAULTS.items()} | {
        f"{name}: the address of its last byte makes an object larger": object_bytes(summaries)[tiny] != 4
    }
    controls = {f"{name}: {what}": is_right(sizes) for what, sizes in _HELD_CONTROLS.items()} | {
        f"{name}: {what}": keeps(callers) for what, callers in _FAR_CONTROLS.items()
    }
    only_small = {what: is_right(sizes) for what, sizes in _HELD_ONLY_SMALL.items()} | {
        f"the arguments are lost behind {what}": keeps(callers) for what, callers in _FAR_ONLY_SMALL.items()
    }
    only_small["a method that passes itself next to an object is none"] = (
        _have(program, probe, THISCALL, {"Tin@User": 0})
    )
    for what, is_so in only_small.items():
        if is_small:
            faults[f"{name}: {what}"] = not is_so
        else:
            controls[f"{name}: not true that {what}"] = is_so
    controls |= {
        f"{name}: a field that is passed on as a float": (
            _fields(_class(program, probe, "Meter8")) == {4: "uint32_t", 8: "float"}
        ),
        f"{name}: other methods": _have(program, probe, THISCALL, {"Hand@User": 0, "Send@Meter8": 0}),
        f"{name}: the header compiles": _errors(folder / f"{name.replace(' ', '_')}_header", program) == 0,
    }
    return faults, controls
