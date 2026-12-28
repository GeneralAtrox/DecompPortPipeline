"""Names for the functions of a stripped PlayStation 2 program, from builds that have symbols.

A function is named if its code equals that of one name only, is long enough to say so, and calls code
that equals what the known one calls. Then its calls are used: what a named function calls has the name that the build gives there, if the code
agrees, and this also decides between several names. A name whose calls lead to functions with
other names is taken back. Whatever stays open is listed with all its names.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable, Protocol

from arch.mips_r5900 import jump_target
from formats.ps2 import MAIN, Ps2Program
from symbols.ps2_functions import Ps2Function
from symbols.ps2_library import Known, difference, outline

NAMED, BY_CALL, AMBIGUOUS, SHORT, REFUTED = "code", "called by a named function", "ambiguous", "short", "refuted"
MINIMUM = 16  # instructions without a linked field that a name needs by code alone
ALONE = 40  # as many say enough even if a function that it calls has changed
Key = tuple[str, int]


@dataclass
class Match:
    """What is known of one function. `names` are the aliases of one name, or several candidates."""

    function: Ps2Function
    fits: list[Known]
    names: frozenset[str] = frozenset()
    how: str = ""
    called: set[frozenset[str]] = field(default_factory=set, repr=False)

    @property
    def is_named(self) -> bool:
        return self.how in (NAMED, BY_CALL)

    @property
    def name(self) -> str:
        return min(self.names) if self.is_named else ""


def _groups(fits: Iterable[Known]) -> list[frozenset[str]]:
    """Names that share an alias are one name."""
    groups: list[set[str]] = []
    for known in fits:
        joined = set(known.names)
        for group in [g for g in groups if g & joined]:
            joined |= group
            groups.remove(group)
        groups.append(joined)
    return [frozenset(group) for group in groups]


class HasFunctions(Protocol):
    def functions(self) -> Iterable[Known]: ...


class Library:
    def __init__(self, builds: Iterable[HasFunctions]) -> None:
        self.by_outline: dict[bytes, list[Known]] = defaultdict(list)
        self.names: set[str] = set()  # of all functions whose code is known
        for build in builds:
            self.add(build.functions())

    def add(self, functions: Iterable[Known]) -> None:
        for known in functions:
            self.by_outline[outline(known.words)].append(known)
            self.names |= known.names

    def fits(self, words: tuple[int, ...], start: int) -> list[Known]:
        return [known for known in self.by_outline.get(outline(words), ()) if not difference(known, words, start)]


class _Naming:
    def __init__(self, program: Ps2Program, functions: Iterable[Ps2Function], library: Library, minimum: int) -> None:
        self.program, self.minimum, self.known_names = program, minimum, library.names
        self.matches: dict[Key, Match] = {}
        self.words: dict[Key, tuple[int, ...]] = {}
        for function in functions:
            key = function.part, function.start
            self.words[key] = tuple(program.part(function.part).words(function.start, function.end))
            self.matches[key] = Match(function, library.fits(self.words[key], function.start))
        self.supported = {
            key: [known for known in match.fits if self._is_supported(match, known)]
            for key, match in self.matches.items()
        }  # fmt: skip
        for key, match in self.matches.items():
            self._by_code(match, self.supported[key])

    def _is_supported(self, match: Match, known: Known) -> bool:
        """Whether the code of each function that it calls equals that of the known one's. A name
        whose code is nowhere in the library says nothing: an archive lacks what others define."""
        for at, names in known.calls.items():
            if names.isdisjoint(self.known_names):
                continue
            callee = self._callee(match, at)
            if callee and not any(names & other.names for other in callee.fits):
                return False
        return True

    def _by_code(self, match: Match, supported: list[Known]) -> None:
        if supported:
            match.fits = supported
        groups = _groups(match.fits)
        if not groups:
            return
        match.names = frozenset().union(*groups)
        if len(groups) > 1:
            match.how = AMBIGUOUS
        else:
            fixed = max(known.fixed for known in match.fits)
            match.how = NAMED if fixed >= (self.minimum if supported else ALONE) else SHORT

    def _callee(self, match: Match, at: int) -> Match | None:
        key = match.function.part, match.function.start
        target = jump_target(self.words[key][at // 4], match.function.start + at)
        return self.matches.get((key[0], target)) or self.matches.get((MAIN, target))

    def _calls(self, match: Match, fits: Iterable[Known]) -> dict[int, set[str]]:
        found: dict[int, set[str]] = defaultdict(set)
        for known in fits:
            for at, names in known.calls.items():
                found[at] |= names
        return found

    def _agrees(self, match: Match, known: Known) -> tuple[int, int]:
        """How many calls lead to a function of the right name, and how many to one of another."""
        right = wrong = 0
        for at, names in known.calls.items():
            callee = self._callee(match, at)
            if callee and callee.is_named:
                right, wrong = (right + 1, wrong) if callee.names & names else (right, wrong + 1)
        return right, wrong

    def settle(self) -> None:
        for _ in range(64):
            if not (self._refute() | self._spread() | self._decide()):
                return

    def _refute(self) -> bool:
        """Take back names whose calls lead elsewhere in every build that has the code."""
        bad = []
        for match in self.matches.values():
            if match.is_named:
                counts = [self._agrees(match, known) for known in match.fits if known.names & match.names]
                if counts and all(wrong for _, wrong in counts) and max(r - w for r, w in counts) <= 0:
                    bad.append(match)
        for match in bad:
            match.how = REFUTED
        return bool(bad)

    def _spread(self) -> bool:
        changed = False
        for match in self.matches.values():
            match.called = set()
        for match in [m for m in self.matches.values() if m.is_named]:
            for at, names in self._calls(match, (k for k in match.fits if k.names & match.names)).items():
                if callee := self._callee(match, at):
                    callee.called.add(frozenset(names))
        for match in self.matches.values():
            if match.how not in (AMBIGUOUS, SHORT) or not match.called:
                continue
            wanted = frozenset.intersection(*match.called)
            left = [known for known in match.fits if known.names & wanted]
            if left and len(groups := _groups(left)) == 1:
                match.names, match.how, changed = groups[0], BY_CALL, True
        return changed

    def _decide(self) -> bool:
        """Between several names, take the only one whose calls all agree."""
        changed = False
        for match in self.matches.values():
            if match.how != AMBIGUOUS:
                continue
            counts = [(known, *self._agrees(match, known)) for known in match.fits]
            left = [known for known, right, wrong in counts if right and not wrong]
            if left and all(wrong for known, _, wrong in counts if known not in left):
                if len(groups := _groups(left)) == 1 and max(known.fixed for known in left) >= self.minimum:
                    match.names, match.how, changed = groups[0], NAMED, True
        return changed


def name_functions(
    program: Ps2Program, functions: Iterable[Ps2Function], library: Library, minimum: int = MINIMUM
) -> dict[Key, Match]:
    naming = _Naming(program, functions, library, minimum)
    naming.settle()
    return naming.matches
