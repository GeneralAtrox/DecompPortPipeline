"""Wrong answers about calls and locals that are only partly seen, asked of `cold_local_shapes`.

Each fault was given once for the build that it is asked of. What was right all along is a control. The
programs are only read.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_call_plants import _errors, _have
from symbols.cold_local_shapes import build_locals, build_wrapper
from symbols.cold_shape_plants import Results
from symbols.cold_sigs import CDECL, STDCALL, THISCALL
from symbols.cold_types import recover_cold_program

_FAULTS = {  # what was wrong in both builds: bytes of arguments, all `__cdecl`
    "an argument next to an inner call is lost if the outer one is cleaned up later": {"TakeKnownZDeferred": 16},
    "the inner call has it too": {"NumDeferred": 4},
    "it is lost behind a callee that ignores its own": {"TakeIgZDeferred": 16, "NumIgDeferred": 4},
    "a call inside one that a __stdcall callee cleans up has its argument": {"NumOnlyStd": 4},
    "one that ignores its own has none there": {"NumIgOnlyStd": 4},
    "one has two of them": {"NumWithTwo": 4},
    "two are lost behind two inner calls": {"TakeInnerTwo": 20, "NumInnerA": 4},
    "a call inside one of an import has its argument": {"NumFarOuter": 4},
    "one is lost behind a __stdcall callee inside": {"TakeHalf": 8, "NumHalf": 4},
    "one is lost behind an import inside": {"TakeFarHalf": 8, "NumFarHalf": 4},
    "a local that is filled and read on the same condition is this": {"CorrelatedZero": 0},
    "a free function is a method, called behind a use of an object": {"FreeMaybeAfterPtr": 0},
    "a free function with a local is one, as a method calls it": {"FreeHelperMaybe": 0, "FirstMaybe": 0},
}
_ONLY_FAST: dict[str, dict[str, int]] = {}
_ONLY_SMALL = {
    "such a local is this next to an argument": {"CorrelatedLocal": 4},
    "one half of a larger one is": {"CorrelatedTwo": 4},
    "one that is read before it is filled is": {"CorrelatedLoop": 4},
    "one that is a pointer is": {"CorrelatedPointer": 4},
    "an object has half of it, before an import is called": {"TakeLooseLocalFar": 8},
    "an object has half of it, before a branch": {"TakeLooseBranch": 8},
    "a free function that passes an object is a method, as one calls it": {"FreeHelperLoose": 0, "FirstLoose": 0},
    "one that is called behind a use of an object is": {"FreeLooseAfterPtr": 0},
}
_CONTROLS = {
    "inner calls": {"NumInnerB": 8, "FloatIg": 4, "NumBeforeTwo": 8, "After": 4},
    "outer calls": {"TakeTail": 12, "TakeFloatIg": 12},
    "locals": {"CorrelatedSum": 4, "Fill": 4, "FillTwo": 4, "SinkInt": 4, "FillPointer": 4},
    "callers": {
        "PassKnownZDeferred": 8, "PassIgZDeferred": 8, "PassOnlyStd": 8, "PassIgOnlyStd": 8, "PassStdTwo": 8,
        "PassInnerTwo": 8, "PassFarOuter": 8, "PassHalf": 8, "PassFarHalf": 8, "PassFloatIg": 8, "PassTail": 8,
        "PassLooseLocalFar": 4, "PassLooseBranch": 4, "CallAfterPtr": 8, "CallLooseAfterPtr": 8,
    },
}  # fmt: skip
_METHODS = {"UseLoose@Meter": 0, "UseMaybe@Meter": 0, "Outer@Meter": 0, "Middle@Meter": 0, "Inner@Meter": 0}


def plant_locals(folder: Path) -> Results:
    folder = folder / "locals"
    folder.mkdir()
    runs = [_plant_build(folder, is_small) for is_small in (False, True)] + [_plant_wrapper(folder)]
    faults, controls = ({k: v for run in runs for k, v in run[n].items()} for n in (0, 1))
    return faults, controls


def _plant_build(folder: Path, is_small: bool) -> Results:
    probe = build_locals(folder, is_small)
    program = recover_cold_program(probe.image)
    name = "small local program" if is_small else "local program"
    wrong, right = (_ONLY_SMALL, _ONLY_FAST) if is_small else (_ONLY_FAST, _ONLY_SMALL)
    faults = {f"{name}: {what}": not _have(program, probe, CDECL, sizes)
              for what, sizes in (_FAULTS | wrong).items()}  # fmt: skip
    controls = {f"{name}: {what}": _have(program, probe, CDECL, sizes) for what, sizes in _CONTROLS.items()} | {
        f"{name}: not true that {what}": _have(program, probe, CDECL, sizes) for what, sizes in right.items()
    } | {
        f"{name}: methods": _have(program, probe, THISCALL, _METHODS),
        f"{name}: callees that clean up": _have(program, probe, STDCALL, {
            "StdTake": 16, "StdTakeTwo": 20, "StdHalf": 12,
        }),
        f"{name}: the header compiles": _errors(folder / f"{name.replace(' ', '_')}_header", program) == 0,
    }  # fmt: skip
    if not is_small:  # with /O1 a function that only a vtable leads to is on no boundary, and not found
        tables = {table.va for one in program.classes for table in one.tables}
        faults |= {
            f"{name}: a table is none, whose only method passes this next to an object": (
                probe.names["?_7SoloActor"] not in tables
            ),
            f"{name}: that method is a free function": not _have(program, probe, THISCALL, {"Act@SoloActor": 0}),
            f"{name}: one with an argument is __stdcall, and its table none": (
                probe.names["?_7SoloArg"] not in tables or not _have(program, probe, THISCALL, {"Go@SoloArg": 4})
            ),
            f"{name}: a method that only a virtual one calls is a free function": (
                not _have(program, probe, THISCALL, {"Hidden@Relay": 0})
            ),
        }
        controls[f"{name}: virtual methods"] = (
            _have(program, probe, THISCALL, {"Pass@Relay": 0, "Twice@Relay": 0})
        )
    return faults, controls


def _plant_wrapper(folder: Path) -> Results:
    probe = build_wrapper(folder)
    program = recover_cold_program(probe.image)
    tables = {table.va for one in program.classes for table in one.tables}
    faults = {
        "com wrapper program: a table whose only method calls another one for its object is none": (
            probe.names["?_7Relayer"] not in tables
        ),
    }
    controls = {
        "com wrapper program: that method": _have(program, probe, STDCALL, {"Notice@Relayer": 8}),
        "com wrapper program: the others": (
            _have(program, probe, THISCALL, {"Count@Relayer": 4, "Reset@Relayer": 0})
        ),
    }
    return faults, controls
