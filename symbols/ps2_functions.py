"""The functions of a PlayStation 2 program without symbols: where each starts and ends, and why.

Three things show a start: a call of it, its address in data or in an instruction, and that the
function before it ends there. An end is where no path from the start goes further. Functions fill
the code without gaps but for zeros up to the next multiple of 8 or 16, so each bound is also
checked by its neighbour. What does not fit together is marked as unsure, with the reason.
"""
from __future__ import annotations

import bisect
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Iterable

from arch.mips_r5900 import constants, flow, takes_frame
from formats.ps2 import MAIN, Ps2Part, Ps2Program
from symbols.ps2_walk import Code, Table, Walk, walk

CALLED, ENTRY, POINTER, ADDRESS, FOLLOWS = "called", "entry", "pointer", "address taken", "follows"
JUMPED, BRANCHED, FRAME = "jumped to", "branched to", "new frame"
_FAR = 0x80  # zeros that never lie between two functions of one stretch of code


@dataclass(frozen=True)
class Ps2Function:
    """`doubts` is empty for a function whose bounds are sure."""

    part: str
    start: int
    end: int
    evidence: tuple[tuple[str, int], ...]
    doubts: tuple[str, ...] = ()
    tables: tuple[Table, ...] = ()
    calls: tuple[tuple[int, int], ...] = ()
    leaves: tuple[tuple[int, int], ...] = ()

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def sure(self) -> bool:
        return not self.doubts


@dataclass
class _Found:
    walk: Walk
    end: int
    tail: bool = False  # unreachable code behind it was added


@dataclass
class _Listing:
    """The work on one part. `starts` has the evidence for each start."""

    part: Ps2Part
    code: Code
    is_open: bool  # nobody says where the code ends
    starts: dict[int, Counter] = field(default_factory=lambda: defaultdict(Counter))
    order: list[int] = field(default_factory=list)
    found: dict[int, _Found] = field(default_factory=dict)
    crossed: dict[int, set[int]] = field(default_factory=lambda: defaultdict(set))

    def add(self, va: int, why: str) -> bool:
        """Whether this is a new start."""
        if va not in self.code:
            return False
        is_new = va not in self.starts
        self.starts[va][why] += 1
        if is_new:
            bisect.insort(self.order, va)
        return is_new

    def limit(self, va: int) -> int:
        at = bisect.bisect_right(self.order, va)
        return self.order[at] if at < len(self.order) else self.code.end

    def before(self, va: int) -> int | None:
        at = bisect.bisect_left(self.order, va)
        return self.order[at - 1] if at else None

    def drop(self, va: int) -> None:
        self.order.remove(va)
        self.starts.pop(va, None)
        self.found.pop(va, None)


def _own(program: Ps2Program, part: Ps2Part, target: int) -> str | None:
    """Which part a call from `part` goes to. From the main program into an overlay nobody can say."""
    if target in part:
        return part.name
    return MAIN if target in program.main else None


class FunctionList:
    def __init__(self, program: Ps2Program) -> None:
        self.program = program
        self.listings: dict[str, _Listing] = {}
        for part in program.parts:
            start, end = part.text or (part.va, part.stored_end & ~3)
            self.listings[part.name] = _Listing(part, Code(part, start, end), part.text is None)
        self._todo: list[tuple[str, int]] = []
        self._start(MAIN, program.entry, ENTRY)
        for part in program.parts:
            for va in part.words(*part.init) if part.init[1] > part.init[0] else ():
                self._start(part.name, va, POINTER)
        self._settle()
        for name, listing in self.listings.items():
            self._first(name, listing)
            self._fill(name)
        while self._pointers():
            for name in self.listings:
                self._fill(name)

    def _start(self, name: str, va: int, why: str) -> bool:
        listing = self.listings[name]
        if not listing.add(va, why):
            return False
        self._todo.append((name, va))
        after = listing.limit(va)
        if after in listing.starts and why != FOLLOWS and listing.starts[after].keys() == {FOLLOWS}:
            if not any(listing.code.span(va, after)):
                listing.drop(after)  # that one began here, with a nop
        before = listing.before(va)
        if before in listing.found and listing.found[before].end > va:
            self._todo.append((name, before))
        return True

    def _first(self, name: str, listing: _Listing) -> None:
        """The first code of a part, which nothing need call."""
        va = listing.code.start
        while va < listing.code.end and not listing.code.word(va):
            va += 4
        if va < (listing.order[0] if listing.order else listing.code.end):
            self._start(name, va, FOLLOWS)
            self._settle()

    def _settle(self) -> None:
        while self._todo:
            name, va = self._todo.pop()
            listing = self.listings[name]
            if va not in listing.starts:
                continue
            done = walk(listing.code, va, listing.limit(va))
            listing.found[va] = _Found(done, done.end)
            if done.faults:
                continue  # perhaps not code at all
            for source, target in done.calls:
                if (after := self._new_frame(listing, done, source)) is not None:
                    self._start(name, after, FRAME)
                if owner := _own(self.program, listing.part, target):
                    self._start(owner, target, CALLED)
            for source, target in done.leaves:
                how = JUMPED if flow(listing.code.word(source)) == "jump" else BRANCHED
                if target and (owner := _own(self.program, listing.part, target)):
                    other = self.listings[owner]
                    if target not in other.starts and not self._inside(other, target):
                        if target in other.code and not walk(other.code, target, other.limit(target)).faults:
                            self._start(owner, target, how)
                    elif target in other.starts:
                        other.starts[target][how] += 1

    @staticmethod
    def _new_frame(listing: _Listing, done: Walk, call: int) -> int | None:
        """Where another function starts behind a call that never comes back: it makes a frame, and
        nothing in this one leads there."""
        va = call + 8
        while va < done.end and not listing.code.word(va):
            va += 4
        is_start = va < done.end and not va % 8 and takes_frame(listing.code.word(va)) and va not in done.aimed
        return va if is_start and any(map(takes_frame, listing.code.span(done.start, call))) else None

    @staticmethod
    def _inside(listing: _Listing, va: int) -> bool:
        before = listing.before(va)
        return before in listing.found and va in listing.found[before].walk.reached

    def _fill(self, name: str) -> None:
        """Take what lies between two functions as another one, or as the end of the first."""
        listing = self.listings[name]
        at = 0
        while at < len(listing.order):
            va = listing.order[at]
            own, limit = listing.found[va], listing.limit(va)
            gap = own.end
            while gap < limit and not listing.code.word(gap):
                gap += 4
            if gap >= limit or own.end == va:
                at += 1
                continue
            is_tail = gap % 8 and gap < (own.end + 7 & ~7)
            if gap % 8 and not is_tail:
                gap &= ~7  # a function whose first instruction is a nop
            trial = walk(listing.code, gap, limit)
            if (loop := min((to for _, to in trial.leaves if own.end <= to < gap), default=0)) and not loop % 8:
                gap, trial = loop, walk(listing.code, loop, limit)
            if trial.faults or trial.end == gap:
                at += 1  # data, or the end of the code
                continue
            if is_tail:
                own.end, own.tail = trial.end, True
                continue
            self._start(name, gap, FOLLOWS)
            self._settle()
            at += 1

    def _pointers(self) -> bool:
        """Addresses of code in data and in instructions. Those inside a function are labels."""
        is_new = False
        for name, listing in self.listings.items():
            part = listing.part
            cases = {t for own in listing.found.values() for table in own.walk.tables
                     for t in range(table.va, table.va + 4 * table.count, 4)}  # fmt: skip
            spans = [(va, own.end) for va, own in sorted(listing.found.items())]
            for va, value in self._values(part, listing, spans, cases):
                if value & 3 or not (owner := _own(self.program, part, value)):
                    continue
                other = self.listings[owner]
                why = POINTER if va else ADDRESS
                if value in other.starts:
                    if not other.starts[value][why]:
                        other.starts[value][why] += 1
                    continue
                before = other.before(value)
                if value not in other.code or before is None or value < other.found[before].end or value % 8:
                    continue
                trial = walk(other.code, value, other.limit(value))
                ends = trial.returns or any(target in other.starts for _, target in trial.leaves)
                if trial.faults or not ends or trial.end - value < 8:
                    continue
                is_new |= self._start(owner, value, why)
                self._settle()
        return is_new

    def _values(
        self, part: Ps2Part, listing: _Listing, spans: list[tuple[int, int]], cases: set[int]
    ) -> Iterable[tuple[int, int]]:
        """(address, value) of words outside of functions, and (0, value) of constants in them."""
        first = part.va
        for start, end in (*spans, (part.stored_end & ~3, 0)):
            if start > first:
                for va, word in zip(range(first, start, 4), part.words(first, start)):
                    if word and va not in cases:
                        yield va, word
            first = max(first, end)
        for start, end in spans:
            for pair in constants(part.words(start, end)):
                if not pair.is_access:
                    yield 0, pair.value

    def functions(self) -> list[Ps2Function]:
        return [f for name in self.listings for f in self._functions(name)]

    def _functions(self, name: str) -> Iterable[Ps2Function]:
        listing = self.listings[name]
        lone = self._lone(listing)
        for va in listing.order:
            own = listing.found[va]
            doubts = [*self._doubts(listing, va, own)]
            if va in lone and not (own.walk.returns and listing.starts[va][POINTER]):
                doubts.append("apart from all code that is called")
            yield Ps2Function(
                name, va, own.end, tuple(sorted(listing.starts[va].items())), tuple(doubts),
                tuple(own.walk.tables), tuple(own.walk.calls), tuple(own.walk.leaves),
            )  # fmt: skip

    @staticmethod
    def _is_shared(listing: _Listing, own: _Found) -> bool:
        """Whether a function goes on in other code by a branch, or is itself such code."""
        code, starts = listing.code, listing.starts[own.walk.start]
        away = any(to and flow(code.word(at)) != "jump" and flow(code.word(at)) != "computed" for at, to in own.walk.leaves)
        return away or bool(own.walk.ran_into) or BRANCHED in starts or starts.keys() == {JUMPED}

    @staticmethod
    def _lone(listing: _Listing) -> set[int]:
        """Functions in stretches of code that hold none which is called."""
        lone, stretch, end = set(), [], 0
        for va in (*listing.order, None):
            if stretch and (va is None or va - end >= _FAR or any(listing.code.span(end, va))):
                if not any(listing.starts[own].keys() & {CALLED, ENTRY} for own in stretch):
                    lone.update(stretch)
                stretch = []
            if va is not None:
                stretch.append(va)
                end = listing.found[va].end
        return lone

    def _doubts(self, listing: _Listing, va: int, own: _Found) -> Iterable[str]:
        done = own.walk
        yield from done.faults
        if va % 8:
            yield "not at a multiple of 8"
        if own.tail:
            yield "ends in code that nothing reaches"
        if done.ran_into and flow(listing.code.word(max(own.end - 8, va))) != "call":
            yield f"runs into {done.ran_into:#x}"
        if any(not table.is_bounded for table in done.tables):
            yield "has a table whose size no comparison gives"
        if done.signs:
            yield "written by hand: it has instructions that no compiler uses"
        before = listing.found.get(listing.before(va))
        if before and before.walk.signs and own.end - va == 8 and listing.starts[va].keys() == {FOLLOWS}:
            yield "a lone return, which may belong to the function before it"
        if BRANCHED in listing.starts[va]:
            yield "shares code with another function"
        if listing.starts[va].keys() == {JUMPED} and before and self._is_shared(listing, before):
            yield "only jumped to, and from code that shares its parts"
        for source, target in done.leaves:
            if target and flow(listing.code.word(source)) in ("branch", "goto"):
                yield f"branches to {target:#x}, outside"
                break


def list_functions(program: Ps2Program) -> list[Ps2Function]:
    return FunctionList(program).functions()
