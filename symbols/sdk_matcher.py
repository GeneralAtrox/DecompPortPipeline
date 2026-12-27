"""Find the functions of static libraries in a linked program (stream 3).

A function's own bytes are not proof: short ones look alike, and libraries share code. A match has
to be the only one of its kind, and something beside it has to agree: calls between matched
functions, functions of the same object file at the right distance, or neighbours from the same
library. A long function may stand alone. One contradiction refuses a match.
"""
from __future__ import annotations

import bisect
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Iterator, Sequence

from arch.mips import PROFILES as MIPS_LE
from core.schema import ProvenanceRecord
from formats.base import BinaryImage
from symbols.plant_report import PlantReport
from symbols.sdk_callees import CalleeCheck, Callees, Links, target_of
from symbols.sdk_signature import Library, Signature

ALONE_BYTES = 64  # a unique function with this many fixed bytes needs no corroboration
NEIGHBOUR_REACH = 0x1000
RANGE_GAP = 0x8000  # code of one library lies together; a larger gap starts another range
MAX_PLACES = 64  # a signature found more often than this says nothing
_ROUNDS = 12


@dataclass(frozen=True)
class SdkMatch:
    va: int
    size: int
    signature: Signature
    corroboration: tuple[str, ...]
    confidence: float

    def provenance(self, build_id: str) -> ProvenanceRecord:
        found = self.signature
        evidence = (f"{found.fixed} fixed bytes", *self.corroboration)
        if found.aliases:
            evidence += (f"also named {', '.join(found.aliases)}",)
        return ProvenanceRecord(
            build_id, f"0x{self.va:08X}", found.name, "sdk_library",
            f"{found.library}({found.unit})", self.confidence, evidence,
        )  # fmt: skip


@dataclass
class SdkReport:
    matches: list[SdkMatch]
    refused: Counter[str] = field(default_factory=Counter)
    skipped: list[str] = field(default_factory=list)


@dataclass(eq=False)
class _Candidate:
    va: int
    signatures: list[Signature]  # all with the same name
    links: Links  # names that its relocations put at addresses

    @property
    def name(self) -> str:
        return self.signatures[0].name

    @property
    def size(self) -> int:
        return len(self.signatures[0].code)


def match_libraries(image: BinaryImage, libraries: Sequence[Library]) -> SdkReport:
    """Every function of `libraries` that is in `image` beyond doubt."""
    report = SdkReport([], skipped=[f"{lib.name}: {s}" for lib in libraries for s in lib.skipped])
    for library in libraries:
        report.refused.update(library.refused)
    fitting = [library for library in libraries if library.arch == image.arch or
               _same_isa(library.arch, image.arch)]  # fmt: skip
    found = _candidates(image, fitting, report.refused)
    report.matches = _Solver(*found, report.refused).solve()
    return report


def run_sdk_plants() -> PlantReport:
    """Give the matcher lookalikes that it has to refuse, and real functions that it has to find."""
    from symbols.sdk_plants import run_plants  # it is built on this module

    return run_plants()


def _same_isa(library: str, image: str) -> bool:
    if library in MIPS_LE and image in MIPS_LE:
        return True
    return library.startswith("ppc_") and image.startswith("ppc_") and "64" not in library + image


# --- places -----------------------------------------------------------------------------------


def _candidates(
    image: BinaryImage, libraries: Sequence[Library], refused: Counter[str]
) -> tuple[list[_Candidate], Links]:
    """Each place where a signature fits and calls what it should. Copies of a function in several
    libraries count once. Then, what long functions refer to that is not the library's."""
    unique: dict[tuple[int, int], list[Signature]] = defaultdict(list)
    for library in libraries:
        for signature in library.signatures:
            unique[signature.content].append(signature)
    found, disputed, check = [], [], CalleeCheck(image, libraries)
    code = [section for section in image.sections if section.executable]
    aligned = 4 if image.arch.startswith("ppc") or image.arch in MIPS_LE else 1
    for group in unique.values():
        places = []
        for section in code:
            places += [section.va + at for at in _places(section.data, group[0], aligned)]
            if len(places) > MAX_PLACES:
                break
        if len(places) > MAX_PLACES:
            refused["found in too many places"] += 1
            continue
        by_name: dict[str, list[Signature]] = defaultdict(list)
        for signature in group:
            by_name[signature.name].append(signature)
        for va in places:
            for same in by_name.values():
                callees = [check.callees(va, signature) for signature in same]
                fitting = [index for index, its in enumerate(callees) if not its.wrong]
                if fitting:
                    kept, its = [same[index] for index in fitting], callees[fitting[0]]
                    found.append((_Candidate(va, kept, tuple(_links(image, va, kept[0]))), its))
                    continue
                refused["a callee is not the library's"] += 1
                if same[0].fixed >= ALONE_BYTES:
                    disputed += callees[0].wrong
    return _supported(found, refused), tuple(disputed)


def _supported(
    found: list[tuple[_Candidate, Callees]], refused: Counter[str]
) -> list[_Candidate]:
    """Without the places that only call code which the libraries do not have, unless a place that
    also calls the library's own code means the same function by the same name. Copies of library
    functions in the program share such callees too, so their number says nothing."""
    vouched = {link for _, its in found if its.proven for link in its.unsure}
    kept = []
    for item, its in found:
        if its.proven or vouched.issuperset(its.unsure):
            kept.append(item)
        else:
            refused["a callee is not the library's"] += 1
    return kept


def _places(data: bytes, signature: Signature, aligned: int) -> Iterator[int]:
    start, length = signature.anchor
    needle, size = signature.code[start : start + length], len(signature.code)
    at = data.find(needle, start)
    while at >= 0:
        begin = at - start
        if begin % aligned == 0 and signature.matches(data[begin : begin + size]):
            yield begin
        at = data.find(needle, at + 1)


def _links(image: BinaryImage, va: int, signature: Signature) -> Iterator[tuple[str, int]]:
    for site in signature.relocs:
        if site.target_kind in ("absolute", "import") or not _is_public(site.target_name):
            continue
        address = target_of(image, va, site)
        if address is not None:
            yield site.target_name, address


def _is_public(name: str) -> bool:
    """Compiler-made names such as `$SG123` and `@45` belong to one object file only."""
    return bool(name) and name[0] not in "$@." and not name.startswith(("??_C@", "_$", "__real@"))


# --- agreement --------------------------------------------------------------------------------


class _Solver:
    """Accepts what is certain, then what the accepted functions corroborate, until no more is."""

    def __init__(
        self, candidates: list[_Candidate], disputed: Links, refused: Counter[str]
    ) -> None:
        self.refused = refused
        self.at: dict[int, list[_Candidate]] = defaultdict(list)
        self.named: dict[str, list[_Candidate]] = defaultdict(list)
        for candidate in candidates:
            self.at[candidate.va].append(candidate)
            self.named[candidate.name].append(candidate)
        self.accepted: dict[int, tuple[_Candidate, tuple[str, ...]]] = {}
        self.expected: dict[str, Counter[int]] = defaultdict(Counter)  # name: address: votes
        for name, address in disputed:
            self.expected[name][address] += 1
        self.places: dict[str, int] = {}
        self.order: list[int] = []

    def solve(self) -> list[SdkMatch]:
        for va, rivals in self.at.items():
            only = rivals[0]
            unique = len(rivals) == 1 and len(self.named[only.name]) == 1
            if unique and only.signatures[0].fixed >= ALONE_BYTES:
                self._accept(only, ("the only place, and the only function that fits",))
        self._drop_contradicted()
        for _ in range(_ROUNDS):
            if not self._round():
                break
        self._drop_contradicted()
        self._drop_outliers()
        for va, rivals in self.at.items():
            if va not in self.accepted:
                self.refused["ambiguous" if len(rivals) > 1 else "not corroborated"] += 1
        return [
            SdkMatch(va, item.size, item.signatures[0], reasons, _confidence(item, reasons))
            for va, (item, reasons) in sorted(self.accepted.items())
        ]

    def _round(self) -> bool:
        self.order = sorted(self.accepted)
        ready = []
        for va, rivals in self.at.items():
            if va in self.accepted:
                continue
            scored = [(self._reasons(rival), rival) for rival in rivals]
            scored = [(why, rival) for why, rival in scored if why]
            if not scored:
                continue
            scored.sort(key=lambda item: -_strength(item[0]))
            if len(scored) > 1 and _strength(scored[0][0]) == _strength(scored[1][0]):
                continue  # two names fit equally well
            why, best = scored[0]
            if len(rivals) > 1 and not _is_named(why):
                continue  # only a call or a distance tells which of two names is meant
            if len(self.named[best.name]) > 1 and not _is_named(why):
                continue  # the same for two places with one name
            ready.append((best, why))
        for best, why in ready:
            self._accept(best, why)
        return bool(ready)

    def _reasons(self, item: _Candidate) -> tuple[str, ...]:
        """What speaks for a candidate; nothing if anything speaks against it."""
        if self._is_contradicted(item):
            return ()
        why = []
        if votes := self.expected[item.name][item.va]:
            why.append(f"called or used here by {votes} matched functions")
        agreed = sum(self.places.get(name) == address for name, address in item.links)
        if agreed:
            why.append(f"refers to {agreed} matched functions")
        near = self._near(item)
        for other in near:
            distance = self._distance(item, other)
            if distance is not None and distance == item.va - other.va:
                why.append("at the right distance from its own file's functions")
                break
        libraries = {s.library for s in item.signatures}
        beside = sum(bool(libraries & {s.library for s in other.signatures}) for other in near)
        if beside >= 2:
            why.append(f"beside {beside} functions of the same library")
        return tuple(why)

    def _is_contradicted(self, item: _Candidate) -> bool:
        votes = self.expected[item.name]
        if votes and not votes[item.va] and not item.signatures[0].is_static:
            return True
        return any(self.places.get(name, address) != address for name, address in item.links)

    def _near(self, item: _Candidate) -> list[_Candidate]:
        low = bisect.bisect_left(self.order, item.va - NEIGHBOUR_REACH)
        high = bisect.bisect_right(self.order, item.va + item.size + NEIGHBOUR_REACH)
        return [self.accepted[va][0] for va in self.order[low:high] if va != item.va
                and va in self.accepted]  # fmt: skip

    @staticmethod
    def _distance(item: _Candidate, other: _Candidate) -> int | None:
        for own in item.signatures:
            for its in other.signatures:
                if (own.library, own.unit, own.section) == (its.library, its.unit, its.section):
                    return own.offset - its.offset
        return None

    def _accept(self, item: _Candidate, why: tuple[str, ...]) -> None:
        self.accepted[item.va] = item, why
        for name in (item.name, *item.signatures[0].aliases):
            self.places.setdefault(name, item.va)
        for name, address in set(item.links):
            self.expected[name][address] += 1

    def _drop_contradicted(self) -> None:
        """Where callers mean another address than the one matched, one side is a lookalike: the
        called function if more callers say so than speak for it, otherwise those callers."""
        for va, (item, _) in list(self.accepted.items()):
            votes, found = self.expected[item.name], item.signatures[0]
            other = max((count for at, count in votes.items() if at != va), default=0)
            if other > votes[va] + (found.fixed >= ALONE_BYTES) and not found.is_static:
                self._remove(va)
                self.refused["contradicted by its callers"] += 1
        for va, (item, _) in list(self.accepted.items()):
            wrong = [
                name
                for name, address in item.links
                if self.places.get(name, address) != address
                and not any(c.signatures[0].is_static for c in self.named[name])
            ]
            if len(wrong) > len(item.links) / 2:
                self._remove(va)
                self.refused["calls something else"] += 1

    def _drop_outliers(self) -> None:
        """A short function far from the rest of its library is chance."""
        ranges: list[list[int]] = []
        for va in sorted(self.accepted):
            if ranges and va - ranges[-1][-1] <= RANGE_GAP:
                ranges[-1].append(va)
            else:
                ranges.append([va])
        for group in ranges:
            for va in group if len(group) < 3 else ():
                item, why = self.accepted[va]
                if item.signatures[0].fixed < ALONE_BYTES and not _is_named(why):
                    self._remove(va)
                    self.refused["far from the rest of its library"] += 1

    def _remove(self, va: int) -> None:
        item, _ = self.accepted.pop(va)
        for name in (item.name, *item.signatures[0].aliases):
            if self.places.get(name) == va:
                del self.places[name]
        for name, address in set(item.links):
            self.expected[name][address] -= 1
            if not self.expected[name][address]:
                del self.expected[name][address]


def _is_named(why: tuple[str, ...]) -> bool:
    """True for evidence about this very function, not only about its surroundings."""
    return any(text.startswith(("called", "refers", "at the right")) for text in why)


def _strength(why: tuple[str, ...]) -> int:
    weights = {"called": 4, "refers": 3, "at": 3, "beside": 1}
    return sum(weights.get(text.split()[0], 0) for text in why)


def _confidence(item: _Candidate, why: tuple[str, ...]) -> float:
    base = min(item.signatures[0].fixed, 200) / 200 * 0.3 + 0.6
    return round(min(0.99, base + 0.03 * _strength(why)), 3)
