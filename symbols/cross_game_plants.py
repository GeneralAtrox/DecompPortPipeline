"""Donors that must not give any name, each just short of one gate, and good ones that must."""
from __future__ import annotations

from dataclasses import replace

from core.cleanroom import MARKER, CleanRoomViolation
from symbols.cross_game import MIN_OWN, MIN_PAIRS, Donor, transplant
from symbols.function_facts import FunctionFacts, ProgramFacts
from symbols.plant_report import PlantReport, judge_plants
from symbols.symbol_library import LibraryNames, SymbolLibrary

_TARGET, _DONOR = 0x401000, 0x10001000
_COUNT = 160


def _program(base: int, callees: list[int | None], codes: list[int] | None = None) -> ProgramFacts:
    """Function i calls function `callees[i]`, and has the code number `codes[i]`."""
    functions = {}
    for index, callee in enumerate(callees):
        calls = () if callee is None else (base + 0x100 * callee,)
        code = f"code {codes[index] if codes else index}"
        va = base + 0x100 * index
        functions[va] = FunctionFacts(va, 0x80, calls=calls, digest=code)
    return ProgramFacts(f"build {base:x}", "x86_32", functions)


def _donor(program: ProgramFacts, name: str = "Donor", **changes: object) -> Donor:
    names = {va: (f"?Run{(va - _DONOR) // 0x100}@{name}@@QAEXXZ",) for va in program.functions}
    return replace(Donor(name, "engine", program, names), **changes)


def _chain(calling: int = _COUNT - 1) -> list[int | None]:
    """Each function calls the next one; only the first `calling` do."""
    return [index + 1 if index < calling else None for index in range(_COUNT)]


_GOOD = _program(_TARGET, _chain()), _donor(_program(_DONOR, _chain()))


def _accepts(target: ProgramFacts, *donors: Donor, library: frozenset[int] = frozenset()) -> bool:
    return bool(transplant(target, donors, library).transplants)


def _wrong_calls(count: int) -> Donor:
    """The last `count` calls of the donor go one function too far."""
    callees = _chain()
    for index in range(_COUNT - 2 - count, _COUNT - 2):
        callees[index] = index + 2
    return _donor(_program(_DONOR, callees))


def _wrong_second_callee(right: bool = False) -> tuple[ProgramFacts, Donor]:
    """60 functions that call each other in a chain and 100 that call one of these and one more.
    In the donor that second one is a function that nothing matches, unless `right`."""
    chain, users, extra = 60, 100, 100
    count = chain + users + 2 * extra

    def build(base: int, seconds: int) -> ProgramFacts:
        functions = {}
        for index in range(count):
            calls: tuple[int, ...] = ()
            if index < chain - 1:
                calls = (index + 1,)
            elif chain <= index < chain + users:
                calls = (index % chain, seconds + index - chain)
            va = base + 0x100 * index
            code = f"code {index}" if index < chain + users + extra else f"{base:x} {index}"
            functions[va] = FunctionFacts(
                va, 0x80, calls=tuple(base + 0x100 * callee for callee in calls), digest=code
            )
        return ProgramFacts(f"build {base:x}", "x86_32", functions)

    seconds = chain + users
    return build(_TARGET, seconds), _donor(build(_DONOR, seconds + (0 if right else extra)))


def _names_the_uncalled() -> bool:
    """The donor's function 20 calls 60. The target's calls a function of its own instead, so its
    60, which looks the same, is not the one that is meant."""
    target_calls, donor_calls = _chain(), _chain()
    target_calls[20], donor_calls[20] = _COUNT, 60
    target = _program(_TARGET, [*target_calls, None], [*range(_COUNT), 9000])
    donor = _donor(_program(_DONOR, [*donor_calls, None], [*range(_COUNT), 9001]))
    given = transplant(target, [donor]).transplants
    return _TARGET + 0x100 * 60 in given or _TARGET + 0x100 * 100 not in given


def _same_callee() -> tuple[ProgramFacts, Donor]:
    """Every function calls the first one, so all calls agree whichever functions are paired."""
    callees: list[int | None] = [None, *[0] * (_COUNT - 1)]
    return _program(_TARGET, callees), _donor(_program(_DONOR, callees))


class _Host:
    """A host that has the marker in the folder `marked`, or does not answer."""

    def __init__(self, marked: str | None = None, answers: bool = True) -> None:
        self.marked, self.answers = marked, answers

    def real_path(self, host: str, path: str) -> str:
        return path

    def exists(self, host: str, path: str) -> bool:
        if not self.answers:
            raise OSError("no route to host")
        return self.marked is not None and path == f"{self.marked}\\{MARKER}"

    def read_bytes(self, host: str, path: str) -> bytes:
        return b"{}"


def _opens(spec: str, probe: _Host | None) -> bool:
    try:
        SymbolLibrary(spec, probe)
    except CleanRoomViolation:
        return False
    return True


def run_plants() -> PlantReport:
    target, good = _GOOD
    own = frozenset(target.functions)
    chosen = sorted(own)[MIN_OWN - 1 :]
    twins = [*range(_COUNT - 1), 0]  # the last function has the code of the first
    rival = _donor(_program(_DONOR, _chain()), "Rival")
    half_denied = LibraryNames(members={"Donor": frozenset({"Stop"})})
    ambiguous = transplant(target, [_donor(_program(_DONOR, _chain(), twins))])
    library = r"laptop2:D:\Library"
    faults = {
        f"{MIN_PAIRS - 1} calls": _accepts(
            _program(_TARGET, _chain(MIN_PAIRS - 1)),
            _donor(_program(_DONOR, _chain(MIN_PAIRS - 1))),
        ),
        "89% agreement": _accepts(target, _wrong_calls(round(0.11 * (_COUNT - 1)))),
        "61% agreement, the rest with functions that nothing matches": _accepts(
            *_wrong_second_callee()
        ),
        "a function that the donor calls and the target does not": _names_the_uncalled(),
        "a control that agrees as often": _accepts(*_same_callee()),
        f"{MIN_OWN - 1} functions of its own": _accepts(target, good, library=frozenset(chosen)),
        "one code, two functions": _TARGET in ambiguous.transplants,
        "two donors with different names": _accepts(target, good, rival),
        "code for another processor": _accepts(replace(target, arch="ppc_32_be"), good),
        "a name that the catalogue does not list": _accepts(
            target, replace(good, listed=half_denied)
        ),
        "a clean-room repository on another machine": _opens(r"laptop2:D:\src\melee", _Host()),
        "a marked folder on another machine": _opens(library, _Host("D:\\Library")),
        "a marked parent on another machine": _opens(library, _Host("D:")),
        "another machine that does not answer": _opens(library, _Host(answers=False)),
        "another machine that nobody asked": _opens(library, None),
        "a machine that is not known": _opens(r"elsewhere:D:\Library", _Host()),
    }
    controls = {
        "a donor with the same engine": _accepts(target, good),
        "callers whose second callee is right too": _accepts(*_wrong_second_callee(right=True)),
        "two donors that agree": _accepts(target, good, replace(good, build_id="Second")),
        "a clean library on another machine": _opens(library, _Host()),
    }
    return judge_plants(faults, controls)
