"""Wrong answers about checks for NULL, callees that are not known and lone methods, asked of `cold_check_shapes`.

Each fault was given once for the build that it is asked of. What was right all along is a control. The
programs are only read.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_branch_plants import _errors, _have
from symbols.cold_check_shapes import build_checks
from symbols.cold_code import ColdImage
from symbols.cold_fixtures import Probe, with_word
from symbols.cold_model import ColdProgram
from symbols.cold_shape_plants import Results
from symbols.cold_sigs import CDECL, STDCALL, THISCALL
from symbols.cold_types import recover_cold_program

_METHODS = {  # what was wrong in both builds: bytes of arguments, all `__thiscall`
    "a method behind a check of an argument is a free function": {"Use@CheckedParam": 0},
    "one with an argument is": {"UseWith@CheckedParam": 4},
    "one is behind a check of a global that a factory filled": {"Use@CheckedMade": 0},
    "one is behind a check of a global that is copied first": {"Use@CheckedCopy": 0},
    "one that does not use its object is": {"Ignore@CheckedCopy": 4},
}
_CALLEES = {  # the same, all `__cdecl`
    "an argument is lost before a call through another pointer": {"TakeTwoEarly": 8},
    "one is lost if the pointers are set while the program runs": {"TakeTwoLate": 8},
    "one is lost behind functions that jump to them": {"TakeTwoJump": 8},
    "two are lost before a branch to such a call": {"TakeThreeEarly": 12},
    "two are lost if the pointers are set while the program runs": {"TakeThreeLate": 12},
    "two are lost behind functions that jump to them": {"TakeThreeJump": 12},
    "one is lost behind three callees that take different sizes": {"TakeMixed": 16},
    "a register that gets a small number is back": {"TakeBehind": 8},
}
_CONTROLS = {
    "free functions behind the same checks": (CDECL, {"FreeFlagged": 0}),
    "free functions that clean up, behind them": (STDCALL, {"FreeStd": 4, "FreeNone": 4}),
    "functions right behind a jump through a pointer": (CDECL, {"AfterJump": 4, "AfterVal": 8}),
    "callees next to one that its callers clean up behind": (CDECL, {"TakeJoin": 4, "TakeAround": 8}),
    "callees next to registers that are kept": (CDECL, {"TakeCount": 8, "TakeSmall": 8}),
    "callers": (CDECL, {
        "PassTwoEarly": 8, "PassTwoLate": 8, "PassTwoJump": 8, "PassThreeEarly": 8, "PassThreeLate": 8,
        "PassThreeJump": 8, "PassJoin": 8, "PassJoin2": 4, "PassAround": 8, "PassCount": 8, "PassSmall": 8,
        "PassBehind": 8, "PassLocal": 4, "CallParam": 4, "CallParamWith": 8, "CallMade": 0, "CallCopy": 0,
        "CallIgnore": 4, "CallFlagged": 4, "CallStd": 8, "CallNone": 4, "RunDevice": 4, "MakeArg": 4, "SinkInt": 4,
    }),
}  # fmt: skip
_LOST_TABLES = ("SoloComArg", "SoloSilentArg", "SoloComKept", "SoloSilentLocal")
_FOUND_TABLES = ("SoloSilentKept", "SoloComInline", "OuterParent", "Reader")
_VIRTUAL = {
    "methods that get the object on the stack": (STDCALL, {
        "Notify@SoloComArg": 8, "Notify@SoloComKept": 8, "Notify@SoloComInline": 8, "RunBox": 8,
    }),
    "methods that get it in a register": (THISCALL, {
        "Go@SoloSilentKept": 4, "Go@SoloSilentLocal": 4, "Read@Reader": 8, "Skip@Reader": 4,
    }),
}  # fmt: skip


def plant_checks(folder: Path) -> Results:
    folder = folder / "checks"
    folder.mkdir()
    runs = [_plant_build(folder, is_small) for is_small in (False, True)]
    faults, controls = ({k: v for run in runs for k, v in run[n].items()} for n in (0, 1))
    return faults, controls


def _plant_build(folder: Path, is_small: bool) -> Results:
    probe = build_checks(folder, is_small)
    program = recover_cold_program(probe.image)
    name = "small check program" if is_small else "check program"
    wrong = [(what, THISCALL, sizes) for what, sizes in _METHODS.items()]
    wrong += [(what, CDECL, sizes) for what, sizes in _CALLEES.items()]
    faults = {f"{name}: {what}": not _have(program, probe, kind, sizes) for what, kind, sizes in wrong} | {
        f"{name}: a pointer that is checked before a call is a number": _child(program, probe) != "void*",
    }
    controls = {f"{name}: {what}": _have(program, probe, *wanted) for what, wanted in _CONTROLS.items()} | {
        f"{name}: the header compiles": _errors(folder / f"{name.replace(' ', '_')}_header", program) == 0,
    }
    if is_small:  # with /O1 a function that only a vtable leads to is on no boundary, and not found
        faults[f"{name}: a method that is only jumped to is not there"] = (
            not _have(program, probe, THISCALL, {"Act@InnerChild": 0})
        )
        return faults, controls
    tables = {table.va for one in program.classes for table in one.tables}
    faults |= {f"{name}: the table of {one} is none": probe.names[f"?_7{one}"] not in tables
               for one in _LOST_TABLES}  # fmt: skip
    faults |= {
        f"{name}: a method that a factory's result shows is __stdcall": (
            not _have(program, probe, THISCALL, {"Go@SoloSilentArg": 4})
        ),
        f"{name}: a caller has an argument more than it is given": not _have(program, probe, CDECL, {"PassMixed": 8}),
        f"{name}: a function begins inside the jump that a section opens with": _is_inside_jump(folder, probe),
    }
    controls |= {f"{name}: the table of {one}": probe.names[f"?_7{one}"] in tables for one in _FOUND_TABLES}
    controls |= {f"{name}: {what}": _have(program, probe, *wanted) for what, wanted in _VIRTUAL.items()}
    controls[f"{name}: a table of functions that get another object is no vtable"] = (
        probe.names["box_ops"] not in tables
    )
    return faults, controls


def _child(program: ColdProgram, probe: Probe) -> str:
    """The type of the member that `OuterParent` checks, and calls a method of."""
    parent = {table.va: one for one in program.classes for table in one.tables}.get(probe.names["?_7OuterParent"])
    return next((field.type_name for field in parent.fields if field.offset == 4), "") if parent else ""


def _is_inside_jump(folder: Path, probe: Probe) -> bool:
    """`jmp dword ptr [..]` is put where the code begins, and its last four bytes are no function. Only
    there was what lies before an address shorter than such a jump."""
    first = min(section.va for section in ColdImage(probe.image).memory.code)
    old = int.from_bytes(probe.image.read_va(first, 4), "little")
    image = with_word(probe, folder / "opens_with_jump.exe", first, old & 0xFFFF0000 | 0x25FF)
    code = ColdImage(image)
    return any(code.is_plausible(first + at) for at in range(2, 6))
