"""Wrong answers about a `push ecx` that makes room, and about what the callee of a pointer takes off while
arguments of another call wait, asked of `cold_entry_shapes`.

Each fault was given once for the build that it is asked of. What was right all along is a control. The
programs are only read.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_call_plants import _errors, _have
from symbols.cold_entry_shapes import build_com_alone, build_entries
from symbols.cold_facts import object_bytes, result_bytes
from symbols.cold_shape_plants import Results
from symbols.cold_sigs import CDECL, STDCALL, THISCALL
from symbols.cold_types import _Recovery, recover_cold_program

_FAULTS = {  # what was wrong in both builds: bytes of arguments, all `__cdecl`
    "an argument before a pointer's callee and an object is lost": {"TakeMakeNTFarZ": 20},
    "one before a pointer's callee and a struct is": {"TakeVecFarZ": 20},
    "one before a callee that is cleaned up by itself is": {"TakeFarC": 16, "TakeKnownZ": 16, "TakeIgZ": 16},
    "room for eight bytes that an import fills is a use of ecx": {"PassFar8": 0},
    "so is that for eight bytes that it returns": {"PassFarMade8": 0},
    "a returned local behind a pointer's callee is this": {"LocalHandleAfterFar": 0},
    "a local that is filled there is": {"LocalOneFilledAfterFar": 0},
}
_ONLY_FAST = {
    "an argument before a pointer's callee and a returned object is lost": {"TakeMadeFromFarInt": 12},
    "a float before them is": {"TakeMadeFromFarFloat": 12},
    "one before a pointer's callee and a double is": {"TakeDoubleFarZ": 16},
    "one before two of them is": {"TakeFarTwo": 16},
    "one between two doubles is": {"TakeFarDeep": 24},
}
_ONLY_SMALL = {
    "room for an object of which one field is set is a use of ecx": {"FreePassLoosePair": 0},
    "room for a returned one is": {"FreePassMadeLoosePair": 0},
    "room for one of which nothing is set is": {"PassNo": 0, "PassMadeNo": 0},
    "room for one behind an argument is": {"PassLooseNum": 4},
    "room for two of them is": {"PassLooseTwo": 0},
    "room for one before another call is": {"PassLooseThen": 4},
    "room for one in the middle of a function is": {"PassLooseMid": 0},
    "room for one is, where a new object is in ecx by chance": {"PassLooseNew": 0},
    "one next to a local has only half of it": {"TakeLooseLocal": 8},
    "arguments are lost behind locals that are filled": {"LocalsTwoFilledAfterFar": 4},
    "a local of eight bytes is this": {"LocalPairAfterFar": 0},
    "its second half is": {"LocalPairSecond": 0},
    "arguments are lost behind such a local": {"LocalPairAfterFarArg": 4, "LocalPairTwice": 4},
    "they are behind one that is filled on two ways": {"LocalPairBranch": 4},
    "they are behind one that a callee returns": {"LocalMadePairAfterFar": 4},
    "a local that a pointer's callee fills is this": {"LocalFilledFar": 0},
    "arguments are lost behind a larger one": {"LocalPairFilledFar": 4},
}
_CONTROLS = {
    "objects that are not seen whole": {
        "TakeLoosePair": 8, "TakeMadeLoosePair": 8, "TakeFar8": 8, "TakeFarMade8": 8, "TakeTri": 12, "TakeLast": 8,
        "TakeNo": 8, "TakeMadeNo": 8, "TakeLooseNum": 12, "TakeLooseTwo": 16, "TakeLooseThen": 8,
        "TakeLooseMid": 8, "TakeLooseNew": 8, "TakeHandleLocal": 4,
    },
    "objects next to this": {"TakeMeter": 12, "TakeMeterB": 12, "TakeGiven": 8, "TakeAlone": 8},
    "callers of those": {"PassTri": 0, "PassLast": 0, "PassLooseLocal": 4, "PassHandleLocal": 4},
    "arguments behind a pointer's callee": {"WideOne": 8, "WideTwo": 12, "WideFour": 16},
    "callers of a pointer's callee": {
        "PassMadeFromFarInt": 8, "PassMadeFromFarFloat": 4, "PassMakeNTFarZ": 8, "PassDoubleFarZ": 8,
        "PassVecFarZ": 8, "PassFarTwo": 8, "PassFarDeep": 8, "PassFarC": 8, "PassFarWide": 4,
        "PassFarTwoWide": 8, "PassFarVec": 8, "PassKnownZ": 8, "PassIgZ": 8, "MaybeSet": 4,
    },
    "results that are copied": {"TakeBig": 36, "TakeVec": 12, "TakeFive": 20, "PassBig": 0, "PassVec": 0},
}  # fmt: skip
_METHODS = {  # that keep `this`, pass it on next to an object, or have such locals themselves
    "Run@Meter": 4, "Own@Meter": 0, "Loc@Meter": 0, "Pair@Meter": 4, "PassIt@Meter": 0, "PassLoose@Meter": 0,
    "PassLooseB@Meter": 0, "Kept@Meter": 4, "Heavy@Meter": 8,
}  # fmt: skip


def plant_entries(folder: Path) -> Results:
    folder = folder / "entries"
    folder.mkdir()
    runs = [_plant_build(folder, is_small) for is_small in (False, True)] + [_plant_com(folder)]
    faults, controls = ({k: v for run in runs for k, v in run[n].items()} for n in (0, 1))
    return faults, controls


def _plant_build(folder: Path, is_small: bool) -> Results:
    probe = build_entries(folder, is_small)
    program = recover_cold_program(probe.image)
    summaries = _Recovery(probe.image).summaries
    results = result_bytes(summaries, object_bytes(summaries))
    name = "small entry program" if is_small else "entry program"

    def is_right(sizes: dict[str, int]) -> bool:
        return _have(program, probe, CDECL, sizes)

    def fills(sizes: dict[str, int]) -> bool:
        return all(results[probe.names[one]] == size for one, size in sizes.items())

    wrong, right = (_ONLY_SMALL, _ONLY_FAST) if is_small else (_ONLY_FAST, _ONLY_SMALL)
    faults = {f"{name}: {what}": not is_right(sizes) for what, sizes in (_FAULTS | wrong).items()} | {
        f"{name}: a result that rep movsd copies has no size": not fills({"MakeBig": 36, "MakeFive": 20}),
    }
    controls = {f"{name}: {what}": is_right(sizes) for what, sizes in _CONTROLS.items()} | {
        f"{name}: not true that {what}": is_right(sizes) for what, sizes in right.items()
    } | {
        f"{name}: methods": _have(program, probe, THISCALL, _METHODS),
        f"{name}: a method whose only caller leaves its own object there": (
            _have(program, probe, THISCALL, {"Give@Meter": 0, "Gives@Meter": 0})
        ),
        f"{name}: a method that is called for a new object": (
            _have(program, probe, THISCALL, {"Alone@Meter": 0})
        ),
        f"{name}: an object that waits on the stack": _have(program, probe, THISCALL, {"ReadKept": 0}),
        f"{name}: results that are stored": fills({"MakePair": 8, "MakeNT": 12, "MakeHandle": 4}),
        f"{name}: the header compiles": _errors(folder / f"{name.replace(' ', '_')}_header", program) == 0,
    }
    is_vec = fills({"MakeVec": 12})
    if is_small:
        faults[f"{name}: one that three movsd copy has none"] = not is_vec
    else:
        controls[f"{name}: a result that is copied by registers"] = is_vec
    return faults, controls


def _plant_com(folder: Path) -> Results:
    probe = build_com_alone(folder)
    program = recover_cold_program(probe.image)
    tables = {table.va for one in program.classes for table in one.tables}
    faults = {
        "com program: a table whose only method has its object on the stack is none": (
            probe.names["?_7Watcher"] not in tables
        ),
    }
    controls = {
        "com program: that method": _have(program, probe, STDCALL, {"Notice@Watcher": 8}),
        "com program: the others": _have(program, probe, THISCALL, {"Count@Watcher": 4, "Reset@Watcher": 0}),
    }
    return faults, controls
