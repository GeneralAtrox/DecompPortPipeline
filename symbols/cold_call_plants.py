"""Wrong answers that only the places that call a function can correct, asked of `cold_call_shapes`.

Each fault was given once for a program such as these: a method that takes its object the other way, an
argument of one call counted for the next or for one inside it, a base that is a further ancestor. The controls are close to
them and have to hold. The programs are only read.
"""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from symbols.cold_call_shapes import (
    build_batch, build_branch, build_line, build_nest, build_objects, build_second,
)  # fmt: skip
from symbols.cold_emit import check_program, compile_header, emit_cold_header, identifiers
from symbols.cold_eval import score_program
from symbols.cold_facts import Summary
from symbols.cold_fixtures import COMPILER, Probe
from symbols.cold_floats import spread_floats
from symbols.cold_model import ColdClass, ColdProgram
from symbols.cold_shape_plants import Results, _class, _fields, _signature
from symbols.cold_sigs import CDECL, STDCALL, THISCALL
from symbols.cold_types import _Recovery, recover_cold_program

_ONE, _TWO = "(uint32_t)", "(uint32_t, uint32_t)"


def _is_called_so(
    folder: Path, program: ColdProgram, one: ColdClass, convention: str, wanted: Sequence[str]
) -> bool:
    """Whether Visual C++ 6 takes a pointer to each method as one that is called like this."""
    name = identifiers(program.classes).get(one.name, "missing")
    uses = "\n".join(
        f"uint32_t ({convention} {name}::*use_{n}){arguments} = &{name}::vf_{4 * n:02X};"
        for n, arguments in enumerate(wanted)
    )
    folder.mkdir()
    header = emit_cold_header(program.classes, program.signatures)
    return compile_header(COMPILER, header, uses, folder)[0] == 0


def _errors(folder: Path, program: ColdProgram) -> int:
    folder.mkdir()
    return check_program(program, COMPILER, folder)[0]


def _have(program: ColdProgram, probe: Probe, convention: str, sizes: dict[str, int]) -> bool:
    return all(_signature(program, probe, name) == (convention, n) for name, n in sizes.items())


def _plant_objects(folder: Path) -> Results:
    probe = build_objects(folder)
    program = recover_cold_program(probe.image)
    visitor, disk = (_class(program, probe, name) for name in ("Visitor", "Disk2"))
    visits = {f"{name}@Visitor": 4 for name in ("First", "Second", "Third", "Both", "Triple")}
    drives = {"Open@Disk2": 8, "Close@Disk2": 4, "Name@Disk2": 4, "Push@Disk2": 12, "Flags@Disk2": 4}
    sums = {f"{name}@Rules5": 8 for name in ("Sum", "Diff", "Mul", "Xor")} | {"Twice@Rules5": 4}
    faults = {
        "object program: methods that use another object are __stdcall": (
            not _have(program, probe, THISCALL, visits)
        ),
        "object program: the header has such methods without their argument": (
            not _is_called_so(folder / "visitor", program, visitor, "", [_ONE] * 5)
        ),
        "object program: methods of a small class with the object on the stack are __thiscall": (
            not _have(program, probe, STDCALL, drives)
        ),
        "object program: the header has the object of such methods as an argument": (
            not _is_called_so(folder / "disk", program, disk, STDCALL, [_ONE, "()", "()", _TWO, "()"])
        ),
        "object program: a class has one kind of methods only": not (
            _have(program, probe, STDCALL, {"Open@Mixed": 8, "Shut@Mixed": 4})
            and _have(program, probe, THISCALL, {"Knock@Mixed": 4, "Turn@Mixed": 4})
        ),
    }
    controls = {
        "object program: methods without a use for any object are __thiscall": (
            _have(program, probe, THISCALL, sums)
        ),
        "object program: the header compiles": _errors(folder / "objects_header", program) == 0,
    }
    return faults, controls


def _plant_batch(folder: Path) -> Results:
    probe = build_batch(folder)
    program = recover_cold_program(probe.image)
    kinds = _fields(_class(program, probe, "Meter2"))
    faults = {
        "batch program: a pointer's callee takes off what is cleaned up later": (
            not _have(program, probe, CDECL, {"Relay": 8})
        ),
        "batch program: a float behind such calls is an integer": kinds.get(16) != "float",
        "batch program: what a callee ignores is an argument of a later call": (
            not _have(program, probe, CDECL, {"OnlyHere": 4})
        ),
    }
    controls = {
        "batch program: a pointer's callee that takes its argument off": (
            _have(program, probe, CDECL, {"RelayTaken": 8, "StubThen": 8})
        ),
        "batch program: a float passed before the clean-up": kinds.get(20) == "float",
        "batch program: integers passed before the clean-up": (
            [kinds.get(at) for at in (4, 8, 12)] == ["uint32_t"] * 3
        ),
        "batch program: arguments of the callees": (
            _have(program, probe, CDECL, {"Keep": 4, "Sink": 4, "LogStub": 4})
        ),
    }
    return faults, controls


def _plant_lines(folder: Path) -> Results:
    probe, other = build_line(folder), build_branch(folder)
    program, second = recover_cold_program(probe.image), recover_cold_program(other.image)
    node, items, deep = (_class(program, probe, name) for name in ("Node", "List", "Deep"))
    left, right, holder = (_class(second, other, name) for name in ("Left", "Right", "Holder"))
    scores = score_program(program, probe.truth)
    direct, recall = scores["inheritance, direct base"], scores["inheritance recall"]
    faults = {
        "line program: the base of a class is its base's base": deep.bases != ((items.name, 0),),
        "line program: not every base is the direct one": not (
            direct.share == recall.share == 1 and direct.total == 2
        ),
        "branch program: a second base of an object from `new` is missing": (
            ((left.name, 0), (right.name, 8)) not in [one.bases for one in second.classes]
        ),
    }
    controls = {
        "line program: the others": node.bases == () and items.bases == ((node.name, 0),),
        "branch program: a member is no base": holder.bases == ((left.name, 0),),
    }
    return faults, controls


def _plant_nest(folder: Path) -> Results:
    """Two programs: one calls a function by itself as well, one only among the arguments of a call."""
    faults, controls = {}, {}
    for name, defines in (("nested calls only", ()), ("nested calls and others", ("ALONE",))):
        probe = build_nest(folder, *defines)
        program = recover_cold_program(probe.image)
        asked = [callee for summary in _Recovery(probe.image).summaries.values()
                 for _, callee in summary.allocations.values()]  # fmt: skip
        faults |= {
            f"{name}: an argument of the call around it is one of the callee": (
                not _have(program, probe, CDECL, {"GetTick": 0})
            ),
            f"{name}: such an argument is the size of an object": probe.names["GetTick"] in asked,
        }
        controls |= {
            f"{name}: the call around it has all arguments": _have(program, probe, CDECL, {"Combine": 8}),
            f"{name}: an ignored argument, its place used again": (
                _have(program, probe, CDECL, {"LogStub": 4, "Wide": 8})
            ),
        }
    return faults, controls


def _plant_second(folder: Path) -> Results:
    probe = build_second(folder)
    program = recover_cold_program(probe.image)
    left, right, mid = (_class(program, probe, name) for name in ("Left", "Right", "MidRight"))
    both = next((one for one in program.classes if (left.name, 0) in one.bases), ColdClass(""))
    owner, heir = (_class(program, probe, name) for name in ("Owner", "Heir"))
    faults = {
        "second base program: the base of a second base is a direct one": (
            both.bases != ((left.name, 0), (mid.name, 8))
        ),
        "second base program: an inherited field points to nothing known": (
            _signature(program, probe, "Name@Drive") != (STDCALL, 4)
        ),
    }
    controls = {
        "second base program: the second base has its own": mid.bases == ((right.name, 0),),
        "second base program: the field is inherited": heir.bases == ((owner.name, 0),),
    }
    return faults, controls


def _plant_votes() -> Results:
    """Two callers pass a field on that x87 code reads as well. One of them follows it as a pointer."""
    def field_is_float(is_pointer: bool) -> bool:
        taker, giver = Summary(0x1000, argument_bytes=4), Summary(0x2000)
        taker.stored_arguments.add(("T", 8, 4))
        giver.passed.add((0x1000, 4, ("F", "T", 12)))
        giver.accesses["T", 12, "f4"] += 1
        if is_pointer:
            giver.pointers.add(("T", 12))
        spread_floats({0x1000: taker, 0x2000: giver})
        return bool(taker.accesses["T", 8, "w4"])

    return ({"votes: a field that is followed as a pointer is passed as a float": field_is_float(True)},
            {"votes: a field that x87 code reads is passed as a float": field_is_float(False)})


def plant_calls(folder: Path) -> Results:
    folder = folder / "calls"
    folder.mkdir()
    faults, controls = _plant_votes()
    for more in (_plant_objects(folder), _plant_batch(folder), _plant_lines(folder), _plant_nest(folder),
                 _plant_second(folder)):  # fmt: skip
        faults, controls = faults | more[0], controls | more[1]
    return faults, controls
