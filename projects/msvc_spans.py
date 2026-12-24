"""How far a value can get, on every way that leads to it and through the loops that move it.

Where ways meet, a value is at its least or most what it was on one of them, and there the comparisons
hold that this way went through. A loop only moves a value away from what it started with: if it moves it
towards the side that is asked for, a comparison has to stop it.
"""
from __future__ import annotations

from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace

import capstone

from core.schema import RelocSite
from projects.msvc_counts import COUNT, Counts
from projects.msvc_flow import MEET
from projects.msvc_jumps import counted_from
from projects.msvc_locals import Locals
from projects.msvc_names import Returned
from projects.msvc_parts import whole_of
from projects.msvc_state import State
from projects.msvc_values import START, Range, Ranges, Symbol, Terms, Value, folded, learned, parts_of, told_of, unknown

LEAST, MOST = 0, 1
_NOTHING, _ROUNDS, _TOLD = 0, 1, 2  # what tells some of a value: how often loops went round, anything else, or both
_MOST_STEPS = 2000


class _EndlessError(Exception):
    """Nothing stops a loop from moving the value on, or nobody knows what it was."""


@dataclass(frozen=True, slots=True)
class End:
    """What a value is at its least or most on one way. `told` says by what some of it is a number now, though the
    rest may be unknown. `is_scaled`: comparisons tell more, but only of an index that does not wrap once it is
    multiplied. `others` are unknowns in it of which the other end is known, together. `way` are the blocks that this
    way came from where others meet it. `own` is what was added to the unknown rest wherever that was put together, but
    for what is a number itself on this way: that much more than its field's distance is no proof of anything. `rounds`
    is what the rounds of loops alone add to it, whatever else is told."""

    value: Value
    told: int = _NOTHING
    others: tuple[tuple[Terms, int], ...] = ()
    is_scaled: bool = False
    way: tuple[tuple[int, int], ...] = ()
    own: int = 0
    rounds: int = 0

    @property
    def is_part(self) -> bool:
        """Whether comparisons, or the ways that lead there, only tell this of a part of it."""
        return bool(self.told & _TOLD and self.value.terms)

    @property
    def is_rest(self) -> bool:
        """The same, or only the rounds of loops."""
        return self.told != _NOTHING and bool(self.value.terms)

    @property
    def is_by_rounds(self) -> bool:
        """Whether the rounds of loops tell some of it, and nothing else does."""
        return self.told == _ROUNDS

    def moved(self, by: int) -> End:
        return replace(self, value=replace(self.value, const=self.value.const + by))

    def may_be(self, ones: Collection[tuple[Symbol, int]] = ()) -> bool:
        """Whether the unknown rest of the value may be 0, but for some that are 1."""
        return all(most >= sum(own for symbol, own in ones if (symbol, own) in terms) for terms, most in self.others)


@dataclass(frozen=True, slots=True)
class _Asked:
    """`name` is the variable that an address is counted from, or empty for a number. `path` are the unknowns
    that led here, each with its distance from the first, or None if they are no plain distance apart. `is_sure`:
    the ends have to hold for every way, and no sum may wrap. Otherwise they are those that some way is told to
    have. `is_other`: it is only asked to know that the end on the other side is one."""

    end: int
    name: str
    path: Mapping[Symbol, int | None]
    at: int = 0
    is_sure: bool = True
    is_other: bool = False


class Spans(Counts):
    def __init__(
        self, code: bytes, sites: Sequence[RelocSite], own: Locals | None = Locals(), returned: Returned = Returned()
    ) -> None:
        super().__init__(code, sites, own)
        self.returned = returned
        self._is_understood = own is not None  # else what the stack held may be forgotten
        # {unknown: the most that it is, counted from its variable's start}, as only a whole loop can tell
        self.capped: dict[Symbol, int] = {}
        self._steps = 0
        self._bits: dict[tuple[int, int], State] = {}  # {(block, the one before): what is held on that way}
        self._stops: dict[tuple, bool] = {}  # {(unknown, variable, end, row of numbers): whether it is never behind it}

    def ends(
        self, value: Value, one: capstone.CsInsn, state: State, end: int, name: str,
        *, is_sure: bool = True, is_by_way: bool = False,
    ) -> list[End]:
        """What an address ahead of an instruction is at its least or most on each way that leads there,
        counted from the start of a variable. Nothing if it has no such end. `is_sure` as in `_Asked`. Only if asked
        for `is_by_way` they tell which way each is of."""
        self._steps, counted = 0, counted_from(value, name)
        if counted is None:
            return []
        ranges, asked = self.told_bits(state).ranges, _Asked(end, name, {}, is_sure=is_sure)
        try:
            found = self._ends(counted, ranges, self.block_of(one), asked)
            return found if is_by_way else list(dict.fromkeys(replace(each, way=()) for each in found))
        except _EndlessError:
            return []

    def told_bits(self, state: State) -> State:
        """What is held, with the ends of each unknown that has fewer bits than a register, or is a mask."""
        return state.copy(self.with_bits(state.ranges))

    def is_forgotten(self, value: Value) -> bool:
        """Whether an unknown was read from the stack where it is not understood what that holds, or where nobody knew
        any more where it ends: it is only unknown here, and may well be told by the code."""
        return any(self._is_forgotten(one) for symbol, _ in value.terms for one in _inner(symbol))

    def _is_forgotten(self, symbol: Symbol) -> bool:
        place = symbol[2][1] if isinstance(symbol[2], tuple) else symbol[2]
        if isinstance(place, Value) and len(place.terms) == 1:
            ((kind, _, register), own), = place.terms
            if own == 1 and (register == "esp" or (kind, register) == ("in", "ebp")):
                return True
        return symbol in self.forgotten or isinstance(place, int) and not self._is_understood

    def _told_on(self, head: int, before: int) -> State:
        """The same for what is held on a way into a block."""
        if (head, before) not in self._bits:
            self._bits[head, before] = self.told_bits(self.edges[head][before])
        return self._bits[head, before]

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
        sum that may wrap is no proof, but still speaks against it: such a value has the ends of both readings."""
        self._steps += 1
        if self._steps > _MOST_STEPS:
            raise _EndlessError
        found: dict[End, None] = {}
        readings = (True,) if asked.is_other else (True, False) if asked.is_sure else (False,)
        lows = {folded(ranges, value, asked.end, is_sure=is_sure): is_sure for is_sure in reversed(readings)}
        for (low, is_told), is_sure in lows.items():
            told = _TOLD * is_told | _ROUNDS * (has_rounds(value) and not has_rounds(low))
            first = End(low, told, is_scaled=is_sure and len(lows) > 1, rounds=_rounds_in(ranges, value, asked.end))
            found |= dict.fromkeys(self._ends_from(value, first, is_sure, (ranges, block), asked))
        return list(found)

    def _ends_from(
        self, value: Value, told: End, is_sure: bool, here: tuple[Ranges, int], asked: _Asked
    ) -> list[End]:
        """The same once all that is known `here` was put into the value."""
        low = told.value
        if any(symbol[0] == COUNT for symbol, _ in low.terms):
            raise _EndlessError
        if (symbol := next((symbol for symbol, _ in low.terms if symbol in self.chosen), None)) is not None:
            return self._of_chosen(symbol, value, here, asked)
        meets = [one for one in low.terms if one[0][0] == MEET]
        rest = Value(low.const, tuple(one for one in low.terms if one[0][0] not in (MEET, START)))
        starts = [one for one in low.terms if one[0][0] == START]
        is_address = bool(starts)
        if low.base or is_address and starts != [((START, 0, asked.name), -1)]:
            raise _EndlessError
        others = parts_of(here[0], rest, 1 - asked.end)
        first = End(rest, told.told, others, told.is_scaled, own=value.const, rounds=told.rounds)
        if not meets:
            if is_address:  # of who knows what
                raise _EndlessError
            return [first]
        is_one = len(meets) == 1 and meets[0][1] == 1
        found = (self._of_one if is_one else self._of_several)(first, meets, is_address, here, asked)
        # What is added to an index may lead over the other end, and how far ahead one is brought back proves nothing if
        # it may have any most, as `folded` has it of a single way. `_sum` asks whether this end is a number.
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
            raise _EndlessError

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
            after = replace(asked, name=name, path={**asked.path, symbol: at}, at=at, is_other=False)
            found = self._of_meet(symbol, here, after)
        except _EndlessError:
            if (stop := self._stopped(symbol, name, here[0], asked.end)) is None:
                raise
            found = [End(Value(stop))]
        return [_sum(first, each, 1) for each in found]

    def _stopped(self, symbol: Symbol, name: str, ranges: Ranges, end: int) -> int | None:
        """The most or least of an unknown, told by a row of numbers that it is none of: it is on the near side of
        that if no way brings it to the far one, where each round of a loop starts on the near side again."""
        counted = counted_from(unknown(symbol), name) if name else unknown(symbol)
        rows = sorted(ranges.get(counted.terms, Range()).barred, reverse=end == LEAST) if counted else ()
        for row in rows:
            asked = symbol, name, end, row
            if asked not in self._stops:
                known = dict(self._stops)
                self._stops[asked] = True  # up to this round
                if not self._is_ahead_of(*asked):  # and then all that was told by it does not hold
                    self._stops = {**known, asked: False}
            if self._stops[asked]:
                return row[0] - 1 if end == MOST else row[1] + 1
        return None

    def _is_ahead_of(self, symbol: Symbol, name: str, end: int, row: tuple[int, int]) -> bool:
        """Of a pointer that starts at an unknown index in its variable nothing else is known."""
        try:
            ends = self._of_meet(symbol, ({}, symbol[1]), _Asked(end, name, {symbol: 0}))
        except _EndlessError:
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
                    raise _EndlessError
                found |= dict.fromkeys(self._ends(way, ranges, here[1], asked))
        return list(found)

    @staticmethod
    def _check_round(symbol: Symbol, at: int, rest: Value, asked: _Asked) -> None:
        """Whether a round of a loop leads away from the end that is asked for, or leaves the value alone."""
        was, side = asked.path[symbol], 1 if asked.end == LEAST else -1
        if was is None or (at - was) * side < 0 or any(own * side < 0 for _, own in rest.terms):
            raise _EndlessError

    def _of_several(
        self, first: End, meets: list, is_address: bool, here: tuple[Ranges, int], asked: _Asked
    ) -> list[End]:
        """Of a sum of unknowns, each of which is taken for itself."""
        found, path = [first], dict.fromkeys(asked.path)
        for symbol, factor in meets:
            if symbol in path:
                raise _EndlessError
            is_own = is_address and factor == 1 and self._is_in(symbol, asked.name)
            is_address = is_address and not is_own
            end = asked.end if factor > 0 else 1 - asked.end
            name = asked.name if is_own else ""
            after = replace(asked, end=end, name=name, path={**path, symbol: 0}, at=0)
            own = self._of_meet(symbol, here, after)
            found = [_sum(one, each, factor) for one in found for each in own]
        if is_address or len(found) > _MOST_STEPS:
            raise _EndlessError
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
        for before, state in self.edges[symbol[1]].items():
            state = self._told_on(symbol[1], before)
            if (ranges := self._known_on(symbol, state, *here)) is None:
                continue
            came = self.held(state, symbol[2])
            came = counted_from(came, asked.name) if came and asked.name else came
            try:
                if came is None or came.base:
                    raise _EndlessError
                ends = self._ends(came, ranges, before, asked)
                found |= {replace(each, way=((symbol[1], before), *each.way)): None for each in ends}
            except _EndlessError:  # one way without an end does not hide those of another one
                if asked.is_sure:
                    raise
        return list(found)

    def _known_on(self, meet: Symbol, state: State, ranges: Ranges, block: int) -> Ranges | None:
        """What is known on one way into the block of a meet, and of that what is known behind it. None if that
        can't be. A value that was made of itself may be of an earlier round than what is known behind the
        block: only what stays the same in all rounds then tells of it."""
        found: Ranges | None = state.ranges
        head, is_carried = meet[1], self.is_carried(meet)
        for key, known in ranges.items() if self.is_over(head, block) else ():
            if is_carried and not all(self.is_steady(symbol, head) for symbol, _ in key):
                continue
            came = {symbol: self.held(state, symbol[2]) for symbol, _ in key if symbol[:2] == (MEET, head)}
            if None in came.values() or not all(symbol in came or self._stays(symbol, head) for symbol, _ in key):
                continue
            value = Value(0, key).renamed(came)
            if value is not None:
                found = learned(found, value, known) if came else told_of(found, key, known)
            if found is None:
                return None
        return found

    def _stays(self, symbol: Symbol, head: int) -> bool:
        """Whether an unknown still stands for the same behind the start of a block as ahead of it: it is only
        made again by going through that block again."""
        home = self.home(symbol)
        return home is None or home != head and home in self.entry and self.is_over(home, head)


def _inner(symbol: Symbol) -> Iterator[Symbol]:
    """What an unknown was put together from, or is a part of, or itself."""
    if symbol[0] == "sum":
        for part, _ in symbol[2].terms:
            yield from _inner(part)
    elif (whole := whole_of(symbol)) is not None:
        yield from _inner(whole)
    else:
        yield symbol


def has_rounds(value: Value) -> bool:
    inner = [part for symbol, _ in value.terms if symbol[0] == "sum" for part, _ in symbol[2].terms]
    return any(symbol[0] == COUNT for symbol in (*inner, *(symbol for symbol, _ in value.terms)))


def _rounds_in(ranges: Ranges, value: Value, end: int) -> int:
    """What the rounds of loops add to a value at its least or most. Nothing if no end of them is known."""
    found, _ = folded(ranges, Value(0, tuple(one for one in value.terms if one[0][0] == COUNT)), end, is_sure=False)
    return 0 if found.terms else found.const


def _sum(one: End, other: End, factor: int) -> End:
    """With so many times what an unknown is on one way in its place: if that is a number, it is told there."""
    scaled = other.value.times(factor)
    total = scaled and one.value.plus(scaled)
    if total is None or total.const != one.value.const + other.value.const * factor:  # it wraps
        raise _EndlessError
    others = tuple(
        (tuple((symbol, own * factor) for symbol, own in terms), number * factor) for terms, number in other.others
    )
    told, is_scaled = one.told | other.told, one.is_scaled or other.is_scaled
    told |= _NOTHING if other.value.terms else _TOLD
    own = one.own + (other.own * factor if other.value.terms else 0)
    rounds = one.rounds + other.rounds * factor
    return End(total, told, one.others + others, is_scaled, one.way + other.way, own, rounds)
