"""What the places of a function hold, told by how often its loops went round.

A place that every round of a loop moves by the same step is `start + step * rounds`. Two places that one
loop moves are then told by the same unknown, so that a counter which ends the loop also tells how far a
pointer gets, and a loop within a loop moves the outer one's places by a plain number.
"""
from __future__ import annotations

from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import replace

from core.schema import RelocSite
from projects.msvc_flow import MEET
from projects.msvc_locals import Locals
from projects.msvc_looks import FAR, nearer, opened, together
from projects.msvc_loops import Loops
from projects.msvc_parts import look_of
from projects.msvc_state import Place, State
from projects.msvc_sums import are_refuted, settled
from projects.msvc_values import (
    COUNT, Range, Symbol, Terms, Value, fitted, folded, learned, least_of, shared, told_of, unknown,
)  # fmt: skip

_MOST_ROUNDS = 100
_MOST_NUMBER = (1 << 31) - 1


def count_of(loop: int) -> Symbol:
    """How often a loop has gone back to its first block."""
    return COUNT, loop, ""


def is_count(key: Terms) -> bool:
    return len(key) == 1 and key[0][0][0] == COUNT


class Counts(Loops):
    def __init__(self, code: bytes, sites: Sequence[RelocSite], own: Locals | None = None) -> None:
        super().__init__(code, sites, own)
        for _ in range(_MOST_ROUNDS):
            self._count()
            if not (never := self._never_taken()):
                return
            # What was put together of such a way is not known any more, so all is asked again without it.
            self.never |= never
            for name in ("_over", "loops"):
                self.__dict__.pop(name, None)
            self._follow()
        self._give_up()

    def _never_taken(self) -> set[tuple[int, int]]:
        """(block, the next) of each way for which the counts of loops tell that it is never taken, or how few bits any
        unknown has at any time."""
        ways = [(before, head, state) for head, ways in self.edges.items() for before, state in ways.items()]
        return {
            (before, head) for before, head, state in ways if id(state) in self._unreached or self._is_refuted(state)
        }

    def _is_refuted(self, state: State) -> bool:
        """Whether what is known on a way, of an unknown, a multiple or a sum, contradicts what bits any of it has."""
        every = dict.fromkeys(symbol for key in state.ranges for symbol, _ in key)
        ends = {((one, 1),): bits for one in every if (bits := self.bits_of(one)) is not None}
        if any(told_of(state.ranges, key, bits) is None for key, bits in ends.items()):
            return True
        is_open = any(len(key) > 1 or key[0][1] != 1 for key in state.ranges)
        return is_open and are_refuted(self.with_bits(state.ranges, tuple((one, 1) for one in every)))

    def _count(self) -> None:
        self._unreached: set[int] = set()  # the states that contradict themselves
        self._apart: dict[int, State] = {}  # {a state: the same with what sums tell of the unknowns in them}
        self.counted: dict[Symbol, Value] = {}  # {the unknown of a loop's first block: what it is}
        self.risen: dict[Symbol, Value] = {}  # the same of pointers that start at an unknown index, which stay unknowns
        for _ in range(_MOST_ROUNDS):
            found: dict[Symbol, Value] = {}
            for head in self.entry:
                found |= self._steady(head) if head in self.loops else self._same(head)
            if not found:
                found = {symbol: value for head in self.loops for symbol, value in self._alike(head)}
            if not found:
                break
            self.counted |= found
            self._settle()
            for head in self.loops:
                self._bound(head)
            self._settle()

    def _ways(self, head: int) -> tuple[list[tuple[int, State]], list[tuple[int, State]]]:
        """(the ways into a loop, the ways back to its first block)"""
        ways, body = self.edges[head].items(), self.loops[head]
        return [one for one in ways if one[0] not in body], [one for one in ways if one[0] in body]

    def _steady(self, head: int) -> Iterator[tuple[Symbol, Value]]:
        """Each place that starts with one value and that all rounds move by the same step."""
        ahead, back = self._ways(head)
        for place, value in self.entry[head].held.items():
            symbol = MEET, head, place
            if value != unknown(symbol):
                continue
            starts = {self.held(state, place) for _, state in ahead}
            moves = {(came := self.held(state, place)) and came.minus(value) for _, state in back}
            if len(starts) != 1 or len(moves) != 1 or None in starts | moves:
                continue
            (start,), (move,) = starts, moves
            if move.terms or move.base or symbol in dict(start.terms):
                continue
            if (found := start.plus(unknown(count_of(head)).times(move.const))) is None:
                continue
            # Where in a variable a pointer starts that goes up from an unknown index is told by `Reach`.
            if start.base and move.const > 0 and any(one[0] != COUNT for one, _ in start.terms):
                self.risen[symbol] = found
                continue
            yield symbol, found

    def _same(self, head: int) -> Iterator[tuple[Symbol, Value]]:
        """Each place that turns out to hold the same on all ways into a block."""
        for place, value in self.entry[head].held.items():
            symbol = MEET, head, place
            if value == unknown(symbol):
                came = {self.held(state, place) for state in self.edges[head].values()}
                if len(came) == 1 and None not in came and symbol not in dict(next(iter(came)).terms):
                    yield symbol, came.pop()

    def _alike(self, head: int) -> Iterator[tuple[Symbol, Value]]:
        """Each place that always holds the same as another one, though a loop moves both."""
        firsts: list[Value] = []
        for place, value in self.entry[head].held.items():
            if value == unknown((MEET, head, place)):
                first = next((one for one in firsts if self._are_same(one, value, set())), None)
                if first is None:
                    firsts.append(value)
                else:
                    yield (MEET, head, place), first

    def _are_same(self, one: Value, other: Value, seen: set[tuple[Value, Value]]) -> bool:
        """Whether two values are the same on every way that leads to them, if they were so a round before."""
        less = Value(-one.const)
        one, other = one.plus(less), other.plus(less)
        if one == other or (one, other) in seen:
            return True
        if len(seen) > _MOST_ROUNDS:
            return False
        seen.add((one, other))
        heads = {symbol[1] for value in (one, other) for symbol, _ in value.terms if symbol[0] == MEET}
        last = next((head for head in heads if all(self.is_over(each, head) for each in heads)), None)
        if last is None:
            return False
        for state in self.edges[last].values():
            came = [self._came(value, last, state) for value in (one, other)]
            if None in came or not self._are_same(*came, seen):
                return False
        return True

    def _came(self, value: Value, head: int, state: State) -> Value | None:
        """What a value was on one of the ways into a block."""
        symbols = [symbol for symbol, _ in value.terms if symbol[:2] == (MEET, head)]
        held = {symbol: self.held(state, symbol[2]) for symbol in symbols}
        if len(symbols) > 1 or None in held.values():
            return None
        return value.replaced(symbols[0], held[symbols[0]]) if symbols else value

    # --- the same values, told by the counts -----------------------------------------------------

    def put(self, value: Value, numbers: Mapping[Symbol, int] | None = None) -> Value:
        """A value with counts, and the numbers that are known of them, in the place of unknowns."""
        for _ in range(_MOST_ROUNDS):
            symbol = next((one for one, _ in value.terms if one in self.counted or numbers and one in numbers), None)
            if symbol is None:
                break
            is_number = symbol not in self.counted
            other = value.replaced(symbol, Value(numbers[symbol]) if is_number else self.counted[symbol])
            if other is None:
                break
            value = other
        some = {symbol: own for symbol, _ in value.terms if (own := self._put_look(symbol)) is not None}
        return (value.renamed(some) or value) if some else value

    def _put_look(self, symbol: Symbol) -> Value | None:
        """The same of some bits of an unknown. None if they are none, or stay what they are."""
        root, look = look_of(symbol) or (symbol, None)
        if look is None or root not in self.counted:
            return None
        moved = Value(look.more).plus(self.put(unknown(root)).times(look.way))
        return self.looked(moved, look._replace(more=0, way=1)) if moved else None

    def in_rounds(self, value: Value) -> Value | None:
        """An address by a pointer that starts at an unknown index, told by how often its loop went round. None if it is
        by no such one."""
        symbol = next((one for one, _ in value.terms if one in self.risen), None)
        found = value.replaced(symbol, self.risen[symbol]) if symbol else None
        return self.put(found) if found else None

    def rise_of(self, symbol: Symbol, ranges: Mapping[Terms, Range], end: int) -> int:
        """How far the rounds of a loop have moved an unknown at least (`end` 0) or at most (1) from what it was ahead of
        the loop, if all of them move it the same way: by no less than the shortest way through a round does. 0 if no most
        is known of them."""
        if symbol[0] != MEET or symbol[1] not in self.loops:
            return 0
        back = [state for _, state in self._ways(symbol[1])[1]]
        for way in (1, -1):
            moves = [self._least_move(state, symbol[2], symbol, way, {}) for state in back]
            if moves and None not in moves and (move := min(moves)) > 0:
                known = ranges.get(((count_of(symbol[1]), 1),), Range())
                return (known[end if way > 0 else 1 - end] or 0) * move * way
        return 0

    def _moved_from(self, state: State, place: Place, own: Collection[Symbol], way: int) -> tuple[Symbol, int] | None:
        """(one of some unknowns, how far it at least was moved up (`way` 1) or down (-1) to what a place holds)"""
        value = self.held(state, place)
        symbol = next((one for one, by in value.terms if one in own and by == 1), None) if value else None
        if symbol is None or value.base:
            return None
        others = tuple(one for one in value.terms if one[0] != symbol)
        least, most = self._ends_of(Value(0, others), state)
        # That of an inner loop has rounds that its own end tells of.
        if others and any(len(key) > 1 or key[0][1] != 1 for key in state.ranges):
            least, most = self._ends_of(Value(0, others), self._told_apart(state))
        return symbol, value.const * way + (least if way > 0 else -most)

    def _told_apart(self, state: State) -> State:
        """The same with what the sums that are told on a way tell of any unknown."""
        if id(state) not in self._apart:
            self._apart[id(state)] = state.copy(settled(self.with_bits(state.ranges), is_plain=True))
        return self._apart[id(state)]

    def _least_move(self, state: State, place: Place, start: Symbol, way: int,
                    path: Mapping[Symbol, int]) -> int | None:  # fmt: skip
        """How far what a place holds has at least been moved up (`way` 1) or down (-1) within a round from what an
        unknown was at its start. None if that is not known. `path` are the unknowns that led here, with how far each
        was moved since."""
        value, body = self.held(state, place), self.loops[start[1]]
        met = [one for one, _ in value.terms if one[0] == MEET and one[1] in body] if value else []
        came = self._moved_from(state, place, [start] if start in met else met[:1], way)
        if came is None or came[0] == start:
            return came and came[1]
        symbol, moved = came
        if len(path) > _MOST_ROUNDS:
            return None
        inner, found = {**{one: by + moved for one, by in path.items()}, symbol: 0}, []
        for before in self.edges[symbol[1]].values():
            if (again := self._moved_from(before, symbol[2], inner, way)) is not None:
                if again[1] + inner[again[0]] < 0:  # an inner loop, which may go round any number of times
                    return None
            elif (own := self._least_move(before, symbol[2], start, way, inner)) is None:
                return None
            else:
                found.append(own)
        return min(found) + moved if found else None

    def held(self, state: State, place: Place) -> Value | None:
        if isinstance(place, Value) and place not in state.held:
            place = self.put(place, numbers_of(state))
        return state.held.get(place)

    def _states(self, body: Collection[int] | None = None) -> Iterator[State]:
        """What is held ahead of each block and on each way, or only of a loop and the ways out of it."""
        yield from (state for head, state in self.entry.items() if body is None or head in body)
        for ways in self.edges.values():
            yield from (state for one, state in ways.items() if body is None or one in body)

    def _learn(self, state: State, key: Terms, known: Range, value: Value | None = None) -> None:
        """Adds what is known of unknowns, or of what now stands for them."""
        is_same = value is None or value == Value(0, key)
        found = told_of(state.ranges, key, known) if is_same else learned(state.ranges, value, known)
        if found is None:
            self._unreached.add(id(state))
        else:
            state.ranges = found

    def _settle(self) -> None:
        self.chosen = {symbol: self.put(value) for symbol, value in self.chosen.items()}
        for state in self._states():
            numbers, ranges, far = numbers_of(state), state.ranges, state.far
            state.held = {
                self.put(place, numbers) if isinstance(place, Value) else place: self.put(value, numbers)
                for place, value in state.held.items()
            }
            state.ranges, state.far = {}, {}
            loose = [(self.put(Value(0, key), numbers), most) for key, most in state.loose.items()]
            state.loose = {one.terms: most for one, most in loose if one.terms and one == unknown(one.terms[0][0])}
            for key, own in ranges.items():
                value = Value(0, key) if is_count(key) else self.put(Value(0, key), numbers)
                if key in state.ranges or value != Value(0, key) or (left := fitted(key, own)) is None:
                    if key in far:
                        self._learn(state, key, nearer({key: own}, far).get(key, Range()), value)
                    was = state.ranges
                    self._learn(state, key, own, value)
                    if key in far:
                        ways = (was, state.far), (state.ranges, opened(was, state.ranges))
                        state.far = together(state.ranges, *ways)
                elif left != Range():
                    state.ranges[key] = left
                    state.far |= {key: far[key]} if key in far else {}
            if state.tested:
                value = self.put(state.tested.value, numbers)
                state.tested = replace(state.tested, value=value, also=())

    # --- how often a loop goes round -------------------------------------------------------------

    def _bound(self, head: int) -> None:
        """Adds what the comparisons of a loop tell of its count, alone or with what the loop leaves alone."""
        body, (ahead, back), count = self.loops[head], self._ways(head), count_of(head)
        alone: Terms = ((count, 1),)
        for state in self._states():
            self._learn(state, alone, Range(0, None))
        keys = {key for _, state in back for key in state.ranges}
        keys |= {shared(state.tested.value.terms)[0] for _, state in back if state.tested and state.tested.value.terms}
        for key in sorted({alone} | {key for key in keys if self._is_steady(key, count, body)}, key=repr):
            is_up = dict(key)[count] > 0
            most = self._most(head, key, Value(0, key).times(1 if is_up else -1), abs(dict(key)[count]))
            for state in self._states(None if key == alone else body) if most is not None else ():
                self._learn(state, key, Range(None, most) if is_up else Range(-most, None))
            # What else is in the sum may have few bits: what they are at least then tells the most of the count alone.
            others = tuple(one for one in key if one[0] != count)
            if most is not None and others:
                rest = Value(0, others).times(1 if is_up else -1)
                near = least_of(self.with_bits({}, others, is_near=True), rest)
                # Whatever is told of it ahead of the loop holds in each round, as the loop leaves it alone.
                least = [least_of(self.with_bits(state.ranges, others), rest) for _, state in ahead]
                least = None if None in least else min(least, default=None)
                for own in (near, least):
                    if own is not None and (own == near or (most - own) // abs(dict(key)[count]) < FAR):
                        for state in self._states():
                            self._learn(state, alone, Range(None, (most - own) // abs(dict(key)[count])))

    def _is_steady(self, key: Terms, count: Symbol, body: Collection[int]) -> bool:
        """Whether all in a sum but the loop's own count stays as it is in the loop."""
        if count not in dict(key):
            return False
        for symbol, _ in key:
            head = symbol[1]
            if symbol[0] == "made":
                head = max(one for one in self.entry if one <= symbol[1])
            if symbol != count and symbol[0] in (MEET, COUNT, "made") and head in body:
                return False
        return True

    def _most(self, head: int, key: Terms, value: Value, step: int) -> int | None:
        """The most that a value is ahead of a round, if every round moves it up by a step and each way back
        asks how far it is, whether it has met a number, or whether it is in a row that no step leads over. The
        value is the unknown part `key` or that less than 0."""
        ahead, back = self._ways(head)
        first = value.replaced(count_of(head), Value())
        starts = [folded(self.with_bits(state.ranges, first.terms), first, 1)[0] for _, state in ahead]
        if any(one.terms or one.base for one in starts):
            return None
        most, met, ends = max(one.const for one in starts), set(), []
        start = most
        is_exact = not first.terms
        for before, state in back:
            known = folded(state.ranges, value, 1)[0]
            if not known.terms:
                most = max(most, known.const + step)
                continue
            if (row := _row_ahead(state.ranges.get(key, Range()), value.terms == key, start, step)) is not None:
                most = max(most, row[0] - 1 + step)
                ends.append(row[1])
                continue
            number = self._number_met(before, head, state, value)
            if number is None or step != 1 and not (is_exact and (number - first.const) % step == 0):
                return None
            met.add(number)
        if len(met) > 1 or met and most > max(met):
            return None
        most = max(met, default=most)
        # It may wrap, or another way back may lead it behind a row, where that no longer stops it.
        return None if most > _MOST_NUMBER or any(end < most for end in ends) else most

    def _number_met(self, before: int, head: int, state: State, value: Value) -> int | None:
        """The number that a value is not where a way leads back to the first block."""
        last, test = list(self.block(before))[-1], state.tested
        if test is None or test.up_to is not None or last.mnemonic not in ("je", "jne"):
            return None
        if not test.value.terms or test.is_of_start():
            return None
        target, after = last.operands[0].imm, last.address + last.size
        if target == after or head != (target if last.mnemonic == "jne" else after):
            return None
        factor, rest = divmod(test.value.terms[0][1], value.terms[0][1])
        scaled = None if rest or not factor else value.times(factor)
        if scaled is None or scaled.terms != test.value.terms:
            return None
        number, rest = divmod(test.number - test.value.const, factor)
        return None if rest else number


def _row_ahead(known: Range, is_up: bool, start: int, step: int) -> tuple[int, int] | None:
    """The first row of numbers that a value is none of, from `start` on, if it is as long as a step. The value
    counts the other way than what is `known` unless `is_up`."""
    rows = known.barred if is_up else {(-last, -first) for first, last in known.barred}
    return min((row for row in rows if row[1] >= start and row[1] - row[0] + 1 >= step), default=None)


def numbers_of(state: State) -> dict[Symbol, int]:
    """The counts that are known exactly."""
    return {
        key[0][0]: own.least for key, own in state.ranges.items()
        if is_count(key) and own.least is not None and own.least == own.most
    }  # fmt: skip
