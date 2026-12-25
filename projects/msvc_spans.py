"""How far a value can get, on every way that leads to it and through the loops that move it.

Where ways meet, a value is at its least or most what it was on one of them, and there the comparisons
hold that this way went through. A loop only moves a value away from what it started with: if it moves it
towards the side that is asked for, a comparison has to stop it.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, replace

import capstone

from core.schema import RelocSite
from projects.msvc_counts import COUNT
from projects.msvc_ends import LEAST, MOST, ROUNDS, TOLD, End, EndlessError, has_rounds, rounds_in, summed
from projects.msvc_flow import MEET
from projects.msvc_jumps import counted_from
from projects.msvc_locals import Locals
from projects.msvc_looks import may_be_in
from projects.msvc_names import Returned
from projects.msvc_state import State
from projects.msvc_told import Told
from projects.msvc_values import START, Range, Ranges, Symbol, Value, folded, learned, parts_of, unknown

Rows = Callable[[str, int], Collection[int]]  # how long the elements of a variable's rows are: see `msvc_types`
_MOST_STEPS = 2000
_MOST_ASIDE = 500  # of what is told where other ways met than those that a value came by


def no_rows(name: str, at: int) -> Collection[int]:
    """For what nobody knows the types of."""
    return ()


@dataclass(frozen=True, slots=True)
class _Asked:
    """`name` is the variable that an address is counted from, or empty for a number. `path` are the unknowns
    that led here, each with its distance from the first, or None if they are no plain distance apart. `is_sure`:
    the ends have to hold for every way, and no sum may wrap. Otherwise they are those that some way is told to
    have. `is_other`: it is only asked to know that the end on the other side is one. `is_moved`: what the rounds of a
    loop add to an unknown that they move on counts as well. `was` are the unknowns that were taken for what the stack
    held there before. `is_near`: ends that are further away than any program is long are left out, see `msvc_ranges`.
    `met` are the blocks of which each way in was already taken for the one that led here. `last` is the last place in
    the variable that the address may be at, if that is to be asked where other ways met."""

    end: int
    name: str
    path: Mapping[Symbol, int | None]
    at: int = 0
    is_sure: bool = True
    is_other: bool = False
    is_moved: bool = False
    was: frozenset[Symbol] = frozenset()
    is_near: bool = True
    met: frozenset[int] = frozenset()
    last: int | None = None

    def is_out(self, end: End) -> bool:
        """Whether an end tells that the address is in none of its places."""
        value = Value(self.at + end.value.const, end.value.terms)
        if value.terms:
            return not may_be_in(value, end.facts, self.last)
        if self.is_near:
            return not 0 <= value.const <= self.last
        return value.const > self.last if self.end == LEAST else value.const < 0  # an index may be far away


class Spans(Told):
    def __init__(
        self, code: bytes, sites: Sequence[RelocSite], own: Locals | None = Locals(), returned: Returned = Returned(),
        rows: Rows = no_rows,
    ) -> None:
        super().__init__(code, sites, own)
        self.returned, self.rows = returned, rows
        # {unknown: the most that it is, counted from its variable's start}, as only a whole loop can tell
        self.capped: dict[Symbol, int] = {}
        self._steps = self._aside = 0
        self._stops: dict[tuple, bool] = {}  # {(unknown, variable, end, row of numbers): whether it is never behind it}

    def ends(
        self, value: Value, one: capstone.CsInsn, state: State, end: int, name: str,
        *, is_sure: bool = True, is_by_way: bool = False, is_moved: bool = False, is_near: bool = True,
        last: int | None = None,
    ) -> list[End]:
        """What an address ahead of an instruction is at its least or most on each way that leads there,
        counted from the start of a variable. Nothing if it has no such end. `is_sure` as in `_Asked`. Only if asked
        for `is_by_way` they tell which way each is of. The others as in `_Asked`."""
        self._steps, self._aside, counted = 0, 0, counted_from(value, name)
        if counted is None:
            return []
        ranges = self.told_bits(state, is_near=is_near).ranges
        asked = _Asked(end, name, {}, is_sure=is_sure, is_moved=is_moved, is_near=is_near, last=last)
        try:
            found = self._ends(counted, ranges, self.block_of(one), asked)
            return found if is_by_way else list(dict.fromkeys(replace(each, way=()) for each in found))
        except EndlessError:
            return []

    def _not(self, counted: Value, one: capstone.CsInsn) -> set[int]:
        return {number + counted.const for terms, number in self.excluded(one) if terms == counted.terms}

    def top(
        self, value: Value, one: capstone.CsInsn, state: State, name: str, starts: Collection[Collection] = ()
    ) -> int | None:
        """The most that a pointer into a variable is, counted from its start. None if nothing stops it,
        or if it has any part of which no most is known. Only of an index in `starts`, which a walk starts with, it
        is enough that comparisons tell the most: that it is one of the variable's nobody else tells either."""
        ends, origins = self.ends(value, one, state, MOST, name), self.origins(value)
        told = [each for each in ends if not each.value.terms]
        is_well = all(each.is_scaled and any({*each.value.terms} <= {*start} for start in starts)
                      for each in ends if each.value.terms)  # fmt: skip
        if not told or not is_well or origins is None:
            return None
        most = max(each.value.const for each in told)
        on_step = self.on_step(most, value, name, MOST)
        if on_step is not None:
            most = on_step
            if most in self._not(counted_from(value, name), one):
                most -= origins.spacing
        return most

    def on_step(self, number: int, value: Value, name: str, end: int) -> int | None:
        """The next number, from an end of a pointer on, that is whole steps from where it started in a variable.
        None if it did not start there, or has no steps."""
        origins = self.origins(value)
        if origins is None or not origins.spacing or any(root.base != name for root in origins.roots):
            return None
        beside = (number - origins.roots[0].const) % origins.spacing
        return number - beside if end == MOST else number + -beside % origins.spacing

    def _ends(self, value: Value, ranges: Ranges, block: int, asked: _Asked) -> list[End]:
        """`ranges` is known at the end of a `block`, or where it is asked in it. What the comparisons tell of a
        sum that may wrap is no proof, but still speaks against it: such a value has the ends of both readings, and
        those that it has by what is told where other ways met."""
        aside = [] if asked.last is None or asked.is_other else self._ends_aside(value, ranges, block, asked)
        try:
            return list(dict.fromkeys([*self._ends_here(value, ranges, block, asked), *aside]))
        except EndlessError:
            if not aside:
                raise
            return aside

    def _ends_aside(self, value: Value, ranges: Ranges, block: int, asked: _Asked) -> list[End]:
        """Those that are out of the variable, if there is one on each way that may lead into a block where something
        else met of which more is told now. One way alone tells nothing: nobody knows whether it is ever taken with
        that."""
        if not value.terms or self._aside > _MOST_ASIDE:
            return []
        if (told := self.told_ahead(value, ranges, block, asked.met, is_near=asked.is_near)) is None:
            return []
        found: dict[End, None] = {}
        for known, before in told[1]:
            out: dict[int, list[End]] = {}
            for end in (asked.end, 1 - asked.end):
                after = replace(asked, end=end, met=asked.met | {told[0]})
                try:
                    out[end] = [each for each in self._ends(value, known, before, after) if after.is_out(each)]
                except EndlessError:  # as with the ways that a value came by itself
                    continue
                if out[end]:
                    break
            if not any(out.values()):
                return []
            found |= dict.fromkeys(out.get(asked.end, ()))
        return list(found)

    def _ends_here(self, value: Value, ranges: Ranges, block: int, asked: _Asked) -> list[End]:
        """What `_ends` says by the ways that the value itself came by."""
        self._steps, self._aside = self._steps + (not asked.met), self._aside + bool(asked.met)
        if self._steps > _MOST_STEPS or self._aside > _MOST_ASIDE:
            raise EndlessError
        found: dict[End, None] = {}
        readings = (True,) if asked.is_other else (True, False) if asked.is_sure else (False,)
        lows = {folded(ranges, value, asked.end, is_sure=is_sure): is_sure for is_sure in reversed(readings)}
        for (low, is_told), is_sure in lows.items():
            told = TOLD * is_told | ROUNDS * (has_rounds(value) and not has_rounds(low))
            first = End(low, told, is_scaled=is_sure and len(lows) > 1, rounds=rounds_in(ranges, value, asked.end))
            found |= dict.fromkeys(self._ends_from(value, first, is_sure, (ranges, block), asked))
        return list(found)

    def _ends_from(
        self, value: Value, told: End, is_sure: bool, here: tuple[Ranges, int], asked: _Asked
    ) -> list[End]:
        """The same once all that is known `here` was put into the value."""
        low = told.value
        if any(symbol[0] == COUNT for symbol, _ in low.terms):
            raise EndlessError
        if (symbol := next((symbol for symbol, _ in low.terms if symbol in self.chosen), None)) is not None:
            return self._of_chosen(symbol, value, here, asked)
        if (symbol := next((one for one, _ in low.terms if self._was_held(one, asked)), None)) is not None:
            return self._of_held(symbol, value, here, replace(asked, was=asked.was | {symbol}))
        meets = [one for one in low.terms if one[0][0] == MEET]
        rest = Value(low.const, tuple(one for one in low.terms if one[0][0] not in (MEET, START)))
        starts = [one for one in low.terms if one[0][0] == START]
        is_address = bool(starts)
        if low.base or is_address and starts != [((START, 0, asked.name), -1)]:
            raise EndlessError
        others = parts_of(here[0], rest, 1 - asked.end)
        facts = () if asked.is_sure else self.facts(rest, here[0])
        first = End(rest, told.told, others, told.is_scaled, own=value.const, rounds=told.rounds, facts=facts)
        if not meets:
            if is_address:  # of who knows what
                raise EndlessError
            return [first]
        is_one = len(meets) == 1 and meets[0][1] == 1
        found = (self._of_one if is_one else self._of_several)(first, meets, is_address, here, asked)
        # What is added to an index may lead over the other end, and how far ahead one is brought back proves nothing if
        # it may have any most, as `folded` has it of a single way. `summed` asks whether this end is a number.
        is_away = low.const != 0 if asked.end == LEAST else low.const < 0
        if is_sure and not asked.is_other and (not is_one or is_away or low.terms != value.terms):
            self._check_other(found, self._ends(value, *here, replace(asked, end=1 - asked.end, is_other=True)))
        return found

    @staticmethod
    def _check_other(found: Collection[End], others: Collection[End]) -> None:
        """Whether a sum can't wrap on the side that nobody asked for: that end has to be a number on each way, but
        for what the way leaves as unknown on both sides, of which nothing is told then."""
        left = {(each.way, each.value.terms) for each in found}
        open_ = {(each.way, each.value.terms) for each in others if each.value.terms}
        if found and not others or open_ - left:
            raise EndlessError

    def _of_one(
        self, first: End, meets: list, is_address: bool, here: tuple[Ranges, int], asked: _Asked
    ) -> list[End]:
        """Of an unknown where ways meet, with something added to it."""
        ((symbol, _),), rest = meets, first.value
        name, at = asked.name if is_address else "", asked.at + rest.const
        try:
            if symbol in asked.path:
                self._check_round(symbol, at, rest, asked)
                return []
            last = None if rest.terms else asked.last
            after = replace(asked, name=name, path={**asked.path, symbol: at}, at=at, is_other=False, last=last)
            found = self._of_meet(symbol, here, after)
        except EndlessError:
            if (stop := self._stopped(symbol, name, here[0], asked)) is None:
                raise
            found = [End(Value(stop))]
        return [summed(first, each, 1) for each in found]

    def _stopped(self, symbol: Symbol, name: str, ranges: Ranges, after: _Asked) -> int | None:
        """The most or least of an unknown, told by a row of numbers that it is none of: it is on the near side of
        that if no way brings it to the far one, where each round of a loop starts on the near side again."""
        counted, end = counted_from(unknown(symbol), name) if name else unknown(symbol), after.end
        rows = sorted(ranges.get(counted.terms, Range()).barred, reverse=end == LEAST) if counted else ()
        for row in rows:
            asked = symbol, name, end, row, after.is_near
            if asked not in self._stops:
                known = dict(self._stops)
                self._stops[asked] = True  # up to this round
                if not self._is_ahead_of(*asked):  # and then all that was told by it does not hold
                    self._stops = {**known, asked: False}
            if self._stops[asked]:
                return row[0] - 1 if end == MOST else row[1] + 1
        return None

    def _is_ahead_of(self, symbol: Symbol, name: str, end: int, row: tuple[int, int], is_near: bool) -> bool:
        """Of a pointer that starts at an unknown index in its variable nothing else is known."""
        try:
            ends = self._of_meet(symbol, ({}, symbol[1]), _Asked(end, name, {symbol: 0}, is_near=is_near))
        except EndlessError:
            return False
        if any(each.value.terms and not name for each in ends):
            return False
        numbers = [each.value.const for each in ends]
        return bool(ends) and (max(numbers) <= row[1] if end == MOST else min(numbers) >= row[0])

    def _of_chosen(self, symbol: Symbol, value: Value, here: tuple[Ranges, int], asked: _Asked) -> list[End]:
        """Of a value with an unknown that is 0 or another one, as a mask has chosen."""
        found: dict[End, None] = {}
        for one in (Value(), self.chosen[symbol]):
            ranges = learned(here[0], one, here[0].get(((symbol, 1),), Range()))  # it was none that is out of these
            if ranges is not None:
                if (way := value.replaced(symbol, one)) is None:
                    raise EndlessError
                found |= dict.fromkeys(self._ends(way, ranges, here[1], asked))
        return list(found)

    def _was_held(self, symbol: Symbol, asked: _Asked) -> bool:
        return not asked.is_sure and symbol not in asked.was and symbol in self.shared_with

    def _of_held(self, symbol: Symbol, value: Value, here: tuple[Ranges, int], asked: _Asked) -> list[End]:
        """Of an unknown that the stack held behind a call or a write that may have changed it, or not: what was told
        of it ahead of that still speaks against it, unless what is told since then contradicts it."""
        found = dict.fromkeys(self._ends(value, *here, asked))
        for one in map(self.put, sorted(self.shared_with[symbol], key=repr)):
            ranges = learned(here[0], one, here[0].get(((symbol, 1),), Range()))
            if ranges is not None and (way := value.replaced(symbol, one)) is not None:
                found |= dict.fromkeys(self._ends(way, ranges, here[1], asked))
        return list(found)

    @staticmethod
    def _check_round(symbol: Symbol, at: int, rest: Value, asked: _Asked) -> None:
        """Whether a round of a loop leads away from the end that is asked for, or leaves the value alone."""
        was, side = asked.path[symbol], 1 if asked.end == LEAST else -1
        if was is None or (at - was) * side < 0 or any(own * side < 0 for _, own in rest.terms):
            raise EndlessError

    def _of_several(
        self, first: End, meets: list, is_address: bool, here: tuple[Ranges, int], asked: _Asked
    ) -> list[End]:
        """Of a sum of unknowns, each of which is taken for itself."""
        found, path = [first], dict.fromkeys(asked.path)
        for symbol, factor in meets:
            if symbol in path:
                raise EndlessError
            is_own = is_address and factor == 1 and self._is_in(symbol, asked.name)
            is_address = is_address and not is_own
            end = asked.end if factor > 0 else 1 - asked.end
            name = asked.name if is_own else ""
            after = replace(asked, end=end, name=name, path={**path, symbol: 0}, at=0, last=None)
            own = self._of_meet(symbol, here, after)
            found = [summed(one, each, factor) for one in found for each in own]
        if is_address or len(found) > _MOST_STEPS:
            raise EndlessError
        return found

    def _is_in(self, symbol: Symbol, name: str) -> bool:
        origins = self.origins(Value(0, ((symbol, 1),)))
        return origins is not None and all(root.base == name for root in origins.roots)

    def _of_meet(self, symbol: Symbol, here: tuple[Ranges, int], asked: _Asked) -> list[End]:
        """The same for what a place holds where ways meet. What is known `here`, in the ranges of a block, was so
        on the way that was taken: those that it contradicts are left out."""
        if asked.name and asked.end == MOST and symbol in self.capped:
            return [End(Value(self.capped[symbol]))]
        found: dict[End, None] = {}
        rise = self.rise_of(symbol, here[0], asked.end) if asked.is_moved else 0
        for before in self.edges[symbol[1]]:
            state = self._told_on(symbol[1], before, is_near=asked.is_near)
            if (ranges := self._known_on(symbol, state, *here, is_near=asked.is_near)) is None:
                continue
            came = self.held(state, symbol[2])
            came = counted_from(came, asked.name) if came and asked.name else came
            try:
                if came is None or came.base:
                    raise EndlessError
                ends = self._ends(came, ranges, before, asked)
                found |= {replace(each, way=((symbol[1], before), *each.way)): None for each in ends}
            except EndlessError:  # one way without an end does not hide those of another one
                if asked.is_sure:
                    raise
        return [each.rounded(rise) for each in found] if rise else list(found)
