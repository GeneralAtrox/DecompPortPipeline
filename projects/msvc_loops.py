"""Which blocks of a function are loops, and what a value was before they moved it."""
from __future__ import annotations

import math
from dataclasses import dataclass
from functools import cached_property

import capstone

from projects.msvc_flow import MEET, OTHERWISE, Flow, Place, State
from projects.msvc_values import Value, unknown

_MOST_ORIGINS = 200


@dataclass(frozen=True)
class Origins:
    """What a value was at first, how far apart those are that it becomes (0 if no loop moves it), whether
    loops move it up (1), down (-1) or both, and the blocks where its ways meet."""

    roots: tuple[Value, ...]
    step: int
    ways: tuple[int, ...]
    meets: frozenset[int]


class Loops(Flow):
    """What a function does, with the questions that are asked of it."""

    def before(self, one: capstone.CsInsn) -> State | None:
        """What is held ahead of an instruction, or None if no way leads to it."""
        head = self.block_of(one)
        if head is None:
            return None
        state = self.entry[head].copy()
        for each in self.block(head):
            if each.address == one.address:
                return state
            self._step(each, state)
        return None

    def block_of(self, one: capstone.CsInsn) -> int | None:
        """The start of the block that an instruction is in."""
        head = max((head for head in self.entry if head <= one.address), default=None)
        is_in = head is not None and any(each.address == one.address for each in self.block(head))
        return head if is_in else None

    def ways_out(self, one: capstone.CsInsn) -> frozenset[int]:
        """The blocks that the jump behind a comparison chooses from: none if something else uses it."""
        head = self.block_of(one)
        behind = [each for each in self.block(head) if each.address > one.address] if head is not None else []
        user = next((each for each in behind if each.mnemonic[0] == "j" or each.mnemonic[:3] == "set"), None)
        is_jump = user is not None and user.mnemonic in OTHERWISE
        return frozenset(self.next[head]) if is_jump else frozenset()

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

    def reaches(self, start: int, end: int, without: int) -> bool:
        """Whether a way leads from one block to another that does not go through a third one."""
        seen, waiting = {without}, [start]
        while waiting:
            one = waiting.pop()
            if one == end:
                return True
            if one not in seen:
                seen.add(one)
                waiting += self.next[one]
        return False

    def met_at(self, head: int) -> set[Place]:
        """The places that hold something else in each round of a loop."""
        return self._met[head]

    def entering(self, head: int, place: Place) -> list[Value]:
        """What a place holds on each way into a loop from outside of it."""
        body = self.loops.get(head, frozenset())
        return [state.held[place] for one, state in self.edges[head].items() if one not in body and place in state.held]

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
                    came = state.held.get(meet[2])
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
        meets = frozenset(one[1] for _, terms in seen for one, _ in terms if one[0] == MEET)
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
