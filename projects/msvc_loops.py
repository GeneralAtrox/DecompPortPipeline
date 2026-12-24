"""Which blocks of a function are loops, and what a value was before they moved it."""
from __future__ import annotations

import math
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from functools import cached_property

import capstone

from core.schema import RelocSite
from projects.msvc_flow import MEET, Flow
from projects.msvc_jumps import OTHERWISE, RELATION, keeps_flags
from projects.msvc_state import Place, State
from projects.msvc_values import START, Symbol, Terms, Value, unknown

_MOST_ORIGINS = 200
_MOST_SOURCES = 2000
_MOST_WEIGHTS = 8


@dataclass(frozen=True)
class Origins:
    """What a value was at first, how far apart those are that it becomes (0 if no loop moves it), whether
    loops move it up (1), down (-1) or both, and the unknowns that stand for it where its ways meet."""

    roots: tuple[Value, ...]
    step: int
    ways: tuple[int, ...]
    meets: frozenset[Symbol]

    @property
    def spacing(self) -> int:
        """All that it becomes lies whole steps of this size apart, or it is one number if this is 0."""
        first = self.roots[0].const if self.roots else 0
        factors = [own for root in self.roots for _, own in root.terms]
        return math.gcd(self.step, *factors, *(root.const - first for root in self.roots))


class Loops(Flow):
    """What a function does, with the questions that are asked of it."""

    def held(self, state: State, place: Place) -> Value | None:
        """What a place holds that the name of an unknown tells of."""
        return state.held.get(place)

    def before(self, one: capstone.CsInsn) -> State | None:
        """What is held ahead of an instruction, or None if no way leads to it."""
        head = self.block_of(one)
        if head is None:
            return None
        return next((state for each, state in self.states(head) if each.address == one.address), None)

    def states(self, head: int) -> Iterator[tuple[capstone.CsInsn, State]]:
        """(instruction, what is held ahead of it) of each in a block. The state is only good until the next."""
        state = self.entry[head].copy()
        for each in self.block(head):
            yield each, state
            self._step(each, state)

    def after(self, one: capstone.CsInsn, state: State) -> State:
        """What is held behind an instruction."""
        found = state.copy()
        self._step(one, found)
        return found

    def block_of(self, one: capstone.CsInsn) -> int | None:
        """The start of the block that an instruction is in."""
        head = max((head for head in self.entry if head <= one.address), default=None)
        is_in = head is not None and any(each.address == one.address for each in self.block(head))
        return head if is_in else None

    def relations(self, one: capstone.CsInsn) -> dict[int, str]:
        """{each block that the jump behind a comparison chooses from: how the two sides stand to each other
        there}. Nothing if anything else may have used or changed the flags in between."""
        head, seen = self.block_of(one), set()
        while head is not None and head not in seen:
            seen.add(head)
            for last in self.block(head):
                if len(seen) == 1 and last.address <= one.address or last.mnemonic == "jmp":
                    continue
                if last.mnemonic in RELATION:
                    target, after = last.operands[0].imm, last.address + last.size
                    ways = {target: RELATION[last.mnemonic], after: RELATION[OTHERWISE[last.mnemonic]]}
                    return ways if target != after and ways.keys() == self.next[head] else {}
                if not keeps_flags(last.mnemonic):
                    return {}
            head = next(iter(self.next[head])) if len(self.next[head]) == 1 else None
        return {}

    def named(self, one: capstone.CsInsn) -> RelocSite | None:
        """The field by which an instruction gives a variable for its address itself."""
        return self._site.get(one.address + one.disp_offset) if one.disp_offset else None

    def is_named(self, one: capstone.CsInsn, value: Value) -> bool:
        """Whether that is the variable that the address is counted from. What stands in the registers may as well
        make it one in another variable."""
        site = self.named(one)
        return site is not None and site.target_name == value.base

    def excluded(self, one: capstone.CsInsn) -> set[tuple[Terms, int]]:
        """(unknown part of a value, number that it is not) by the jumps that the only way here has taken."""
        found, head = set(), self.block_of(one)
        while head is not None and len(self.edges[head]) == 1:
            ((before, state),) = self.edges[head].items()
            last = list(self.block(before))[-1] if before in self.entry else None
            if last is None:
                break
            other = {last.address + last.size: OTHERWISE.get(last.mnemonic, "")}
            target = last.operands[0].imm if last.mnemonic in OTHERWISE else None
            jump = last.mnemonic if head == target else other.get(head, "")
            if state.tested and state.tested.up_to is None and jump == "jne" and target not in other:
                found.add((state.tested.value.terms, state.tested.number - state.tested.value.const))
            head = before
        return found

    @cached_property
    def _over(self) -> dict[int, set[int]]:
        """{block: those that every way to it goes through}"""
        found = {head: set(self.entry) for head in self.entry}
        is_new = True
        while is_new:
            is_new = False
            for head in sorted(self.entry):
                ways = [found[one] if one in found else set() for one in self.edges[head]]
                over = {head} | set.intersection(*ways)
                if over != found[head]:
                    found[head], is_new = over, True
        return found

    def is_over(self, one: int, other: int) -> bool:
        """Whether every way to the other block goes through this one."""
        return one in self._over[other]

    @cached_property
    def _carried(self) -> dict[Symbol, bool]:
        """{unknown: whether it is made of itself} of those that were asked for"""
        return {}

    @cached_property
    def loops(self) -> dict[int, frozenset[int]]:
        """{first block of a loop: all of its blocks}"""
        found: dict[int, frozenset[int]] = {}
        for head, ways in self.edges.items():
            waiting = [one for one in ways if one in self._over and head in self._over[one]]
            body = {head}
            while waiting:
                one = waiting.pop()
                if one not in body:
                    body.add(one)
                    waiting += self.edges[one]
            if len(body) > 1 or head in ways:
                found[head] = frozenset(body)
        return found

    def reaches(self, start: int, end: int, without: int | None = None) -> bool:
        """Whether a way leads from one block to another, and does not go through a third one if that is given."""
        seen, waiting = {without}, [start]
        while waiting:
            one = waiting.pop()
            if one == end:
                return True
            if one not in seen:
                seen.add(one)
                waiting += self.next[one]
        return False

    def is_carried(self, symbol: Symbol) -> bool:
        """Whether what a place holds where ways meet was made of what it held there before, in an earlier round of
        a loop or of any other cycle. Where ways only meet within a loop, each round makes it anew."""
        if symbol not in self._carried:
            seen, waiting = set(), [symbol]
            while waiting:
                came = [one for value in self.came_from(waiting.pop()) for one, _ in value.terms]
                waiting += {one for one in came if one not in seen}
                seen |= set(came)
            self._carried[symbol] = symbol in seen
        return self._carried[symbol]

    def home(self, symbol: Symbol) -> int | None:
        """The block that an unknown is made in. None if it is what the function was given."""
        if symbol[0] in ("in", START):
            return None
        return symbol[1] if symbol[0] != "made" else max((one for one in self.entry if one <= symbol[1]), default=-1)

    def is_steady(self, symbol: Symbol, head: int) -> bool:
        """Whether an unknown stays what it is however often a way leads back to a block."""
        home = self.home(symbol)
        return home is None or home != head and home in self.entry and not self.reaches(head, home)

    def is_made_of(self, value: Value, symbols: Collection[Symbol]) -> bool:
        """Whether a value is one of the unknowns, moved or not, on every way that leads to it."""
        seen, waiting = set(), [value]
        while waiting:
            meets = [symbol for symbol, _ in waiting.pop().terms if symbol[0] == MEET]
            if any(symbol in symbols for symbol in meets):
                continue
            if not meets:
                return False
            if meets[0] not in seen:
                seen.add(meets[0])
                waiting += [self.held(state, meets[0][2]) or Value() for state in self.edges[meets[0][1]].values()]
        return True

    def entering(self, head: int, place: Place) -> list[Value]:
        """What a place holds on each way into a loop from outside of it."""
        body = self.loops.get(head, frozenset())
        return [state.held[place] for one, state in self.edges[head].items() if one not in body and place in state.held]

    def sources(self, value: Value) -> set[Value] | None:
        """A value and all that it was made from where ways met, alone and with what is added to it, as far as
        that is known. None if they are too many, or if one of them has too many unknowns to tell."""
        found, waiting = {value}, [(value, frozenset())]
        while waiting:
            one, seen = waiting.pop()
            for symbol, _ in one.terms:
                if symbol in seen:
                    continue
                for came in self.came_from(symbol):
                    if (whole := one.replaced(symbol, came)) is None:
                        return None
                    new = {came, whole} - found
                    waiting += [(each, seen | {symbol}) for each in new]
                    found |= new
                if len(found) > _MOST_SOURCES:
                    return None
        return found

    def came_from(self, symbol: Symbol) -> set[Value]:
        """What an unknown may be where ways met, or where a mask has chosen."""
        if symbol in self.chosen:
            return {Value(), self.chosen[symbol]}
        ways = self.edges[symbol[1]].values() if symbol[0] == MEET else ()
        return {self.held(state, symbol[2]) for state in ways} - {None}

    def is_from(self, value: Value, name: str) -> bool:
        """Whether a value may hold the address of a variable on some way, and is no mere distance on all of them.
        What an address was subtracted from is none: whoever has it can make the address again."""
        met: dict[Symbol, set[int]] = {}  # how often the address is in an unknown, on each way

        def weights(one: Value | None) -> set[int]:
            found = {one.weight(name) if one else 0}  # nothing is lost that was not asked for: see `msvc_uses`
            for symbol, own in one.terms if one else ():
                if symbol[0] == MEET:
                    ways = met.setdefault(symbol, set())
                    found = {weight + own * way for weight in found for way in ways}
            return found

        is_new = True
        while is_new:
            known, found = len(met), weights(value)
            is_new = len(met) > known
            for symbol in list(met):
                ways = {way for state in self.edges[symbol[1]].values() for way in weights(self.held(state, symbol[2]))}
                if len(ways) > _MOST_WEIGHTS:
                    return True
                is_new = is_new or ways != met[symbol] or len(met) > known
                met[symbol] = ways
        return bool(found - {0})

    def origins(self, value: Value) -> Origins | None:
        """None if they are too many to tell."""
        roots, moves, seen, waiting = [], [], {}, [value]
        while waiting:
            one = waiting.pop()
            meet = next((symbol for symbol, _ in one.terms if symbol[0] == MEET), None)
            key = one.base, one.terms
            if meet is None:
                roots += [one] if one not in roots else []
            elif key not in seen:
                seen[key] = one.const
                if len(seen) > _MOST_ORIGINS:
                    return None
                factor = dict(one.terms)[meet]
                for state in self.edges[meet[1]].values():
                    came = self.held(state, meet[2])
                    if came is None:
                        return None
                    if dict(came.terms).get(meet) == 1:  # it is moved from where it was
                        by = came.minus(unknown(meet))
                        moves += [(key, key, factor * by.const), *((key, key, factor * own) for _, own in by.terms)]
                    elif (other := one.replaced(meet, came)) is not None:
                        waiting.append(other)
                        moves.append((key, (other.base, other.terms), other.const - one.const))
                    else:
                        return None
        moves = [one for one in moves if one[1] in seen]
        steps = [seen[start] + by - seen[end] for start, end, by in moves]
        ways = tuple(way for way in (1, -1) if _is_turning(moves, way))
        meets = frozenset(one for _, terms in seen for one, _ in terms if one[0] == MEET)
        return Origins(tuple(roots), math.gcd(*steps), ways, meets)


def _is_turning(moves: list[tuple[object, object, int]], way: int) -> bool:
    """Whether some round of moves leads up (1) or down (-1): the furthest that each can get then grows
    without an end."""
    furthest = {start: 0 for start, _, _ in moves}
    for _ in range(len(furthest) + 1):
        is_new = False
        for start, end, by in moves:
            if furthest[start] + by * way > furthest.get(end, 0):
                furthest[end], is_new = furthest[start] + by * way, True
        if not is_new:
            return False
    return True
