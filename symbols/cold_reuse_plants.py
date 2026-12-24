"""Wrong answers about a register that has one callee first and another one later on, asked of
`cold_reuse_shapes`.

Each fault was given once for both builds. What was right all along is a control. The programs are only read.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_branch_plants import _errors, _have
from symbols.cold_reuse_shapes import build_reuses
from symbols.cold_shape_plants import Results
from symbols.cold_sigs import CDECL
from symbols.cold_types import recover_cold_program

_FAULTS = {  # `Take(LateUnknown(x), z, 7)`: two arguments are lost if the callee inside seems to take them
    "TakeReuse": "a register that is loaded again before a branch has the import still",
    "TakeFar": "one that is loaded again has it, with a call on both ways",
    "TakeCopy": "a copy of a register has what that one had at first",
    "TakeSwap": "a register that xchg names last keeps what it had",
    "TakeSwapFar": "one that it does keeps it behind a branch",
    "TakeSwapKept": "one of two that xchg swaps keeps it",
    "TakeBefore": "one that it names before the callee that is asked for keeps it",
    "TakePart": "a register of which the low half is written keeps what it had",
    "TakePartFar": "one of which it is keeps it behind a branch",
    "TakePartByte": "one of which a byte is written keeps it",
    "TakeLate": "an import that is loaded before a branch is lost behind it",
    "TakeLateCopy": "a copy of one that is loaded there is lost",
    "TakeLateSwap": "one that xchg moves to another register is lost",
    "TakeLock": "a register that a locked xchg names last keeps what it had",
    "TakeLockBefore": "one that a locked xchg names before the callee that is asked for keeps it",
    "TakeAdd": "a register that xadd names last keeps what it had",
    "TakeAddBefore": "one that xadd names before that callee keeps it",
    "TakeLockAdd": "one that a locked xadd names last keeps it",
    "TakeLockAddBefore": "one that a locked xadd names before that callee keeps it",
    "TakeLateAdd": "an import that xadd moves to another register is lost",
    "TakeId": "a register that cpuid writes to keeps what it had",
    "TakeIdBefore": "one that cpuid writes to before that callee keeps it",
    "TakeAll": "a register that popad takes back has what was loaded since pushad",
    "TakeSlot": "the address where an import is kept is a function that takes nothing off",
    "TakeEither": "an import is lost where the way that is looked at first has another callee",
    "TakeEitherTwo": "two of them are, where only the last of four ways has both",
    "TakeChoice": "a function whose address was in a register before the callee is not known",
}
_CALLERS = ("PassFar", "PassSwapFar", "PassPartFar")  # had more arguments, for what seemed to be left
_SPLIT_CALLERS = ("PassEither", "PassEitherTwo")  # the same, for a callee that only one way knows
_CONTROLS = {
    "a register that has the import all along": (
        "TakeSame", "TakeSameCopy", "TakeCompared", "TakeSameAll", "TakeSameSwap",
    ),
    "one that has another callee on one side of a branch only": ("TakeSides",),
}


def plant_reuses(folder: Path) -> Results:
    folder = folder / "reuses"
    folder.mkdir()
    runs = [_plant_build(folder, is_small) for is_small in (False, True)]
    faults, controls = ({k: v for run in runs for k, v in run[n].items()} for n in (0, 1))
    return faults, controls


def _plant_build(folder: Path, is_small: bool) -> Results:
    probe = build_reuses(folder, is_small)
    program = recover_cold_program(probe.image)
    name = "small reuse program" if is_small else "reuse program"
    faults = {f"{name}: {what}": not _have(program, probe, CDECL, {one: 12}) for one, what in _FAULTS.items()}
    faults[f"{name}: their callers have arguments that nobody passes"] = not _have(
        program, probe, CDECL, dict.fromkeys(_CALLERS, 12)
    )
    faults[f"{name}: callers with a callee that one way knows have them"] = not _have(
        program, probe, CDECL, dict.fromkeys(_SPLIT_CALLERS, 12)
    )
    if is_small:  # the others lie on a boundary, where they are found by that
        faults[f"{name}: a function that only its address leads to is not found"] = not _have(
            program, probe, CDECL, {"OnlyLeft": 4, "OnlyRight": 4}
        )
    controls = {
        f"{name}: {what}": _have(program, probe, CDECL, dict.fromkeys(names, 12))
        for what, names in _CONTROLS.items()
    } | {
        f"{name}: the other callers": _have(program, probe, CDECL, {
            one: 12 for one in (name.replace("Take", "Pass") for name in (*_FAULTS, *sum(_CONTROLS.values(), ())))
            if one not in (*_CALLERS, *_SPLIT_CALLERS, "PassChoice")
        } | {"PassOther": 8, "SinkInt": 4, "PassChoice": 16}),
        f"{name}: a handler of exceptions is no function": not is_small or (
            {probe.names[one] for one in ("Handling", "GoingOn")}.isdisjoint(program.signatures)
        ),
        f"{name}: the header compiles": _errors(folder / f"{name.replace(' ', '_')}_header", program) == 0,
    }  # fmt: skip
    return faults, controls
