"""Take names from the symbols of another game that shares an engine or middleware (stream 5).

Equal code is weak proof: two unrelated programs share thousands of short functions. So a donor
has to earn trust as a whole first. Functions are paired by their code with all addresses left
out. Then the calls, which played no part in that, have to agree: where a pair calls two paired
functions at the same place, those should be a pair as well. A control with the callers rotated
shows how often that happens by chance, for instance because everything calls `operator delete`.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Iterable, Mapping, Sequence

from core.schema import ProvenanceRecord
from symbols.function_facts import ProgramFacts
from symbols.graph import is_placeholder
from symbols.neutral_names import neutral_name
from symbols.plant_report import PlantReport
from symbols.symbol_library import LibraryNames

MIN_PAIRS = 50  # calls that were compared between matched functions
MIN_AGREEMENT = 0.90
MIN_MARGIN = 0.50  # of the agreement over that of the control
MIN_OWN = 50  # matched functions that belong to the game and not to a compiler's library
MIN_CODE = 24  # bytes; shorter functions are equal by chance

Pairs = Mapping[int, int]


@dataclass(frozen=True, eq=False)
class Donor:
    """A build with known names. `library` holds the functions that came with its compiler or a
    kit; `listed` is the catalogue's list of its names."""

    build_id: str
    engine: str
    program: ProgramFacts
    names: Mapping[int, Sequence[str]]
    library: frozenset[int] = frozenset()
    listed: LibraryNames | None = None


@dataclass(frozen=True)
class GateResult:
    """How a donor did. `refusal` is empty if it passed every gate."""

    donor: str
    matched: int
    compared: int
    agreement: float
    control: float
    own: int
    refusal: str = ""

    @property
    def margin(self) -> float:
        return self.agreement - self.control


@dataclass(frozen=True)
class Transplant:
    va: int
    donor: str
    donor_va: int
    name: str
    agreeing_calls: int

    def provenance(self, build_id: str) -> ProvenanceRecord:
        evidence = (f"same code as 0x{self.donor_va:08X}", f"{self.agreeing_calls} calls agree")
        confidence = round(0.8 + 0.03 * min(self.agreeing_calls, 5), 3)
        return ProvenanceRecord(
            build_id, f"0x{self.va:08X}", self.name, "cross_game", self.donor, confidence, evidence
        )


@dataclass
class CrossGameReport:
    transplants: dict[int, Transplant] = field(default_factory=dict)
    gates: list[GateResult] = field(default_factory=list)
    refused: Counter[str] = field(default_factory=Counter)


def match_code(target: ProgramFacts, donor: ProgramFacts) -> dict[int, int]:
    """Functions with the same code, if no other function on either side has it."""
    if target.arch != donor.arch:
        return {}
    sides = []
    for program in (target, donor):
        by_digest: dict[str, list[int]] = defaultdict(list)
        for function in program.functions.values():
            if function.digest and function.size >= MIN_CODE:
                by_digest[function.digest].append(function.va)
        sides.append(by_digest)
    return {
        ours[0]: sides[1][digest][0]
        for digest, ours in sides[0].items()
        if len(ours) == 1 and len(sides[1].get(digest, ())) == 1
    }


@dataclass
class _Calls:
    """The calls that agree or differ, by the functions of the target that this speaks for or
    against, and how many calls were compared."""

    agree: Counter[int] = field(default_factory=Counter)
    differ: Counter[int] = field(default_factory=Counter)
    same: int = 0
    compared: int = 0

    @property
    def rate(self) -> float:
        return self.same / self.compared if self.compared else 0.0


def _compare_calls(
    target: ProgramFacts, donor: ProgramFacts, pairs: Pairs, callers: Pairs
) -> _Calls:
    """`callers` says whose calls are compared. A call counts if either side of it goes to a
    matched function: if the other side then goes to one without a partner, that is a difference
    too. A difference speaks against the caller, against the function that the target calls, and
    against the one that it should call by what the donor does. Each caller and callee count once."""
    calls = _Calls()
    partner = {b: a for a, b in pairs.items()}
    for a, b in callers.items():
        ours, theirs = target.functions[a].calls, donor.functions[b].calls
        for x, y in dict.fromkeys(zip(ours, theirs)):
            if (x, y) == (a, b) or not (x in pairs or y in partner):
                continue
            calls.compared += 1
            if pairs.get(x) == y:
                calls.same += 1
                calls.agree.update((a, x))
            else:
                calls.differ.update({a, x, partner.get(y, x)})
    return calls


def _rotated(pairs: Pairs) -> dict[int, int]:
    """Every function with the partner of another one: what chance alone gives."""
    ours, theirs = sorted(pairs), [pairs[a] for a in sorted(pairs)]
    shift = max(1, len(ours) // 2)
    return dict(zip(ours, theirs[shift:] + theirs[:shift]))


def judge_donor(
    target: ProgramFacts, donor: Donor, pairs: Pairs, library: frozenset[int]
) -> GateResult:
    """Hold the donor to every gate. `library` are functions of the target that came with its
    compiler or a kit; every game built with that compiler has them."""
    calls = _compare_calls(target, donor.program, pairs, pairs)
    compared, agreement = calls.compared, calls.rate
    control = _compare_calls(target, donor.program, pairs, _rotated(pairs)).rate
    own = sum(a not in library and b not in donor.library for a, b in pairs.items())
    refusal = ""
    if target.arch != donor.program.arch:
        refusal = f"it is {donor.program.arch} code, not {target.arch}"
    elif compared < MIN_PAIRS:
        refusal = f"only {compared} calls between matched functions, of at least {MIN_PAIRS}"
    elif agreement < MIN_AGREEMENT:
        refusal = f"only {agreement:.0%} of the calls agree"
    elif agreement - control < MIN_MARGIN:
        refusal = f"a rotated control agrees nearly as often ({control:.0%})"
    elif own < MIN_OWN:
        refusal = f"only {own} matched functions are the game's own, of at least {MIN_OWN}"
    return GateResult(
        donor.build_id, len(pairs), compared, round(agreement, 4), round(control, 4), own, refusal
    )


def _single_name(donor: Donor, va: int) -> str | None:
    """The donor's name for a function; None if it has several, or its catalogue denies it."""
    names = {name for name in donor.names.get(va, ()) if not is_placeholder(name)}
    if len(names) != 1:
        return None
    name = names.pop()
    qualified = neutral_name(name)
    return None if donor.listed and qualified and donor.listed.denies(qualified) else name


def transplant(
    target: ProgramFacts, donors: Iterable[Donor], library: frozenset[int] = frozenset()
) -> CrossGameReport:
    """Names for functions of `target`, from every donor that passes the gates.

    A function needs a call that agrees and none that disagrees. Donors that name it differently
    cancel each other out, however many there are for either name.
    """
    report = CrossGameReport()
    offers: dict[int, dict[str, Transplant]] = defaultdict(dict)
    for donor in donors:
        pairs = match_code(target, donor.program)
        gate = judge_donor(target, donor, pairs, library)
        report.gates.append(gate)
        if gate.refusal:
            continue
        calls = _compare_calls(target, donor.program, pairs, pairs)
        agree, differ = calls.agree, calls.differ
        for a, b in pairs.items():
            name = _single_name(donor, b)
            if differ[a]:
                report.refused["a call disagrees"] += 1
            elif not agree[a]:
                report.refused["no call confirms it"] += 1
            elif name is None:
                report.refused["the donor has no single name"] += 1
            else:
                offer = Transplant(a, donor.build_id, b, name, agree[a])
                known = offers[a].get(name)
                if known is None or known.agreeing_calls < offer.agreeing_calls:
                    offers[a][name] = offer
    for va, names in offers.items():
        if len(names) == 1:
            report.transplants[va] = next(iter(names.values()))
        else:
            report.refused["donors compete"] += 1
    return report


def run_cross_game_plants() -> PlantReport:
    """Offer the matcher donors that it has to refuse, and good ones that it has to accept."""
    from symbols.cross_game_plants import run_plants  # it is built on this module

    return run_plants()
