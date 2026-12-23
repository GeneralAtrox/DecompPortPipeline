"""Misleading pairs of builds for the build aligner, with the pair it must not report.

Each world has the same functions on both sides, at other addresses. A fault then changes one side
so that two functions that do not belong together share evidence.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Callable

from symbols.cross_build import align_builds
from symbols.function_facts import FunctionFacts, ProgramFacts
from symbols.plant_report import PlantReport, judge_plants

_LEFT, _RIGHT = 0x401000, 0x80003000
_STEP = 0x200
_COUNT = 24
_SUBJECT, _OTHER = 20, 22  # not neighbours, and unlike all others without any anchor

Functions = dict[int, FunctionFacts]
Change = Callable[[Functions, Functions], None]


def _at(base: int, index: int) -> int:
    return base + index * _STEP


def _world(base: int) -> Functions:
    """Functions 0 to 15 have a string each. 16 to 19 call the subject and the other one among
    these. The subject calls 0, 1 and 2, the other one 3, 4 and 5."""
    functions = {}
    for index in range(_COUNT):
        va, size = _at(base, index), 0x100 + 8 * index
        strings = (f"a unique message {index}",) if index < 16 else ()
        functions[index] = FunctionFacts(va, size, strings)

    def calls(caller: int, *callees: int) -> None:
        targets = tuple(_at(base, callee) for callee in callees)
        functions[caller] = replace(functions[caller], calls=targets)

    for caller in range(16, 20):
        calls(caller, caller - 16, _SUBJECT, caller - 12, _OTHER, caller - 8)
        functions[caller] = replace(functions[caller], strings=(f"another message {caller}",))
    calls(_SUBJECT, 0, 1, 2)
    calls(_OTHER, 3, 4, 5)
    return functions


def _alone(functions: Functions) -> None:
    """Without its callers, the subject has only its own evidence."""
    for caller in range(16, 20):
        functions[caller] = replace(functions[caller], calls=())


def _string_collision(left: Functions, right: Functions) -> None:
    _alone(left), _alone(right)
    left[_SUBJECT] = replace(left[_SUBJECT], strings=("Could not open the file %s",))
    right[_OTHER] = replace(right[_OTHER], strings=("Could not open the file %s",))


def _string_shared_by_two(left: Functions, right: Functions) -> None:
    _string_collision(left, right)
    for index in (6, 10):
        right[index] = replace(right[index], strings=right[_OTHER].strings)


def _constant_collision(left: Functions, right: Functions) -> None:
    _alone(left), _alone(right)
    floats = (0x41230000, 0x42F60000, 0x40490FDB, 0x3FB504F3)
    left[_SUBJECT] = replace(left[_SUBJECT], floats=floats)
    right[_OTHER] = replace(right[_OTHER], floats=floats)


def _one_constant(left: Functions, right: Functions) -> None:
    _alone(left), _alone(right)
    for side, index in ((left, _SUBJECT), (right, _OTHER)):
        side[index] = replace(side[index], floats=(0x41230000,), calls=())


def _swapped_callee(left: Functions, right: Functions) -> None:
    """The callers on the right call the two in the other order."""
    swap = {right[_SUBJECT].va: right[_OTHER].va, right[_OTHER].va: right[_SUBJECT].va}
    for caller in range(16, 20):
        calls = tuple(swap.get(va, va) for va in right[caller].calls)
        right[caller] = replace(right[caller], calls=calls)


def _near_tie(left: Functions, right: Functions) -> None:
    """Two functions on the right have nearly the same claim to the subject."""
    _alone(left), _alone(right)
    texts = "first shared text", "second shared text", "third shared text"
    left[_SUBJECT] = replace(left[_SUBJECT], strings=texts, calls=())
    right[_OTHER] = replace(right[_OTHER], strings=texts[:2], calls=())
    right[_SUBJECT] = replace(right[_SUBJECT], strings=texts[1:], calls=())


def _trivial_against_real(left: Functions, right: Functions) -> None:
    _string_collision(left, right)
    left[_SUBJECT] = replace(left[_SUBJECT], calls=(), size=6, leaf="const 1")
    right[_OTHER] = replace(right[_OTHER], calls=())


def _far_too_large(left: Functions, right: Functions) -> None:
    _string_collision(left, right)
    left[_SUBJECT] = replace(left[_SUBJECT], calls=(), size=0x1800)
    right[_OTHER] = replace(right[_OTHER], calls=())


_FAULTS: dict[str, Change] = {
    "a string of another function": _string_collision,
    "a string that three functions use": _string_shared_by_two,
    "the constants of another function": _constant_collision,
    "a single constant in common": _one_constant,
    "callees in swapped order": _swapped_callee,
    "two candidates that come close": _near_tie,
    "a trivial function against a real one": _trivial_against_real,
    "a function many times as large": _far_too_large,
}


def _by_address(functions: Functions) -> Functions:
    return {function.va: function for function in functions.values()}


def _program(build_id: str, functions: Functions, tables: dict | None = None) -> ProgramFacts:
    return ProgramFacts(build_id, build_id, _by_address(functions), tables or {})


def _reports(change: Change | None, pair: tuple[int, int]) -> bool:
    left, right = _world(_LEFT), _world(_RIGHT)
    if change:
        change(left, right)
    found = align_builds(_program("left", left), _program("right", right)).pairs
    return found.get(_at(_LEFT, pair[0])) == _at(_RIGHT, pair[1])


def _shifted_slot(added: bool) -> bool:
    """A class with eight slots that `return 0`, one of which a derived class overrides. If a slot
    is added in front of that one, the slot at the old place is a different function."""

    def build(base: int, count: int, overridden: int) -> ProgramFacts:
        functions = {
            index: FunctionFacts(_at(base, index), 8, leaf="const 0") for index in range(count)
        }
        functions[count] = FunctionFacts(_at(base, count), 8, leaf="const 1")
        slots = [_at(base, index) for index in range(count)]
        derived = [*slots[:overridden], _at(base, count), *slots[overridden + 1 :]]
        tables = {"Thing": {0: tuple(slots)}, "Tree": {0: tuple(derived)}}
        return _program(f"build {base:x}", functions, tables)

    left = build(_LEFT, 8, 4)
    right = build(_RIGHT, 9, 5) if added else build(_RIGHT, 8, 4)
    found = align_builds(left, right).pairs
    return found.get(_at(_LEFT, 4)) == _at(_RIGHT, 4)


def _twins(right_order: tuple[str, str], pairs: str, both: bool = False) -> bool:
    """`f1` and `f2` have the same code, between the same neighbours. `f1` calls X and `f2` calls Y,
    which others call too.
    The build on the right has them in `right_order`. Says whether `pairs` came out: the twins
    "swapped" or "right", at least one of them or `both`."""

    def build(base: int, order: tuple[str, str]) -> tuple[ProgramFacts, dict[str, int]]:
        names = ["before", *order, "after", "X", "Y"]
        at = {name: _at(base, index) for index, name in enumerate(names)}
        functions = {}
        for index, (name, va) in enumerate(at.items()):
            if name in order:
                callee = at["X" if name == "f1" else "Y"]
                functions[index] = FunctionFacts(va, 0x60, calls=(callee,), digest="one code")
            else:
                strings = (f"a unique message of {name}",)
                functions[index] = FunctionFacts(va, 0x100, strings, digest=f"code of {name}")
        for index in range(20, 28):
            va, callee = _at(base, index), at["X" if index % 2 else "Y"]
            functions[index] = FunctionFacts(va, 0x40, calls=(callee,), digest=f"{base} {index}")
        return ProgramFacts(f"build {base:x}", "x86_32", _by_address(functions)), at

    (left, ours), (right, theirs) = build(_LEFT, ("f1", "f2")), build(_RIGHT, right_order)
    found = align_builds(left, right).pairs
    partner = {"f1": "f2", "f2": "f1"} if pairs == "swapped" else {"f1": "f1", "f2": "f2"}
    hits = [found.get(ours[a]) == theirs[b] for a, b in partner.items()]
    return all(hits) if both else any(hits)


def _silent_twins() -> bool:
    """Twins that call nothing and that nobody calls: only their order speaks, which proves
    nothing."""

    def build(base: int) -> ProgramFacts:
        functions = {
            index: FunctionFacts(_at(base, index), 0x60, digest="one code") for index in (1, 2)
        }
        for index in (0, 3):
            text = (f"a unique message {index}",)
            functions[index] = FunctionFacts(_at(base, index), 0x100, text, digest=f"code {index}")
        return ProgramFacts(f"build {base:x}", "x86_32", _by_address(functions))

    found = align_builds(build(_LEFT), build(_RIGHT)).pairs
    return any(_at(_LEFT, index) in found for index in (1, 2))


def run_plants() -> PlantReport:
    faults = {name: _reports(change, (_SUBJECT, _OTHER)) for name, change in _FAULTS.items()}
    faults["a slot after an added virtual function"] = _shifted_slot(added=True)
    faults["twins in swapped order, each with one callee"] = _twins(("f2", "f1"), "swapped")
    faults["twins that only their order tells apart"] = _silent_twins()
    controls = {
        "twins in swapped order, by their callee": _twins(("f2", "f1"), "right", both=True),
        "twins in the same order, by their callee": _twins(("f1", "f2"), "right", both=True),
        "a function known by its callers": _reports(None, (_SUBJECT, _SUBJECT)),
        "a function with a unique string": _reports(None, (7, 7)),
        "a slot of an unchanged class": _shifted_slot(added=False),
    }
    return judge_plants(faults, controls)
