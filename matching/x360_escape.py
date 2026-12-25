"""What code does with an address that it makes from that of a variable, but that is not in it.

`&s_a[4]` can be where a loop over `s_a` stops, and just as well the variable behind `s_a`. The
instruction is the same, so its result is followed: an address that is only compared or subtracted
is a limit. One that is read through, stored, passed on or returned is the address of something.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence, Set
from dataclasses import dataclass
from functools import cached_property

from matching.x360_flow import (
    LOAD_WIDE, NOWHERE, SLOT, STORES, WIDE, copied_register, leaders_after_jumps,
    put_aside, read_registers, signed, successors, written_registers,
)  # fmt: skip
from matching.x360_signature import FLOAT, NOTHING, PLACES, signature_of

ESCAPES, COMPARED, BOUNDS = "escapes", "compared", "bounds"  # with anything; only with its own variable

# What a register can hold: the address itself, or moved by some bytes; an address of the variable
# it was made from; a distance between two of these; the address minus something unknown, and
# something unknown minus the address; anything else that was put there; what may be an argument.
_LIMIT, _MOVED, _OWN, _DISTANCE, _LEFT, _INDEX, _OTHER, _GIVEN = range(8)
_ADDRESSES = frozenset({_LIMIT, _MOVED})
_RELATED = _ADDRESSES | {_OWN}
_TOLD = _ADDRESSES | {_LEFT, _INDEX}  # what tells where the address is
_TRACKED = _TOLD | {_DISTANCE}
_Facts = frozenset[int]
_State = dict[int, _Facts]
_SET: _Facts = frozenset({_OTHER})
_PERHAPS = NOWHERE | {_GIVEN}

_FLOATS = 200  # where the floating-point registers begin in a state
_ARGUMENTS = range(3, 3 + PLACES)
_STORES_X = frozenset({149, 150, 151, 181, 183, 214, 215, 247, 407, 439, 660, 661, 662, 725, 918})
_STORES_FLOAT_X = frozenset({663, 695, 727, 759, 983})
_VECTORS_X = frozenset({6, 7, 38, 39, 71, 103, 135, 167, 199, 231, 359, 487, 519, 551, 647, 679,
                        775, 807, 903, 935})  # fmt: skip
_CACHE_X = frozenset({54, 86, 246, 278, 470, 982, 1014})
_FLOAT_LOADS_X = frozenset({535, 567, 599, 631})
_LOADS_X = frozenset({20, 21, 23, 53, 55, 84, 87, 119, 279, 311, 341, 343, 373, 375, 532, 533, 534,
                      597, 790}) | _FLOAT_LOADS_X  # fmt: skip
_REACHES = _LOADS_X | _STORES_X | _STORES_FLOAT_X | _VECTORS_X | _CACHE_X
_SHIFTS = frozenset({24, 27, 536, 539, 792, 794, 824, 826, 827})
_PRODUCTS = frozenset({9, 11, 73, 75, 233, 235, 457, 459, 489, 491})
_NO_SOURCE = frozenset({19, 83, 339, 371, 598, 854})
_MILLICODE = re.compile(r"_*(save|rest)(?:gprlr|gpr|fpr|vmx)_\d+")
_LOADS, _STORES_D = frozenset({*range(32, 36), *range(40, 44), 46, *range(48, 52), 58}), frozenset({
    *range(36, 40), 44, 45, 47, *range(52, 56), 62})  # fmt: skip
_WITH_R0 = frozenset({7, 8, 10, 11, 12, 13})  # where a register 0 is r0; in an address it is the number 0
_UPDATES = frozenset({33, 35, 37, 39, 41, 43, 45, 49, 51, 53, 55})


@dataclass(frozen=True, eq=False)
class Routine:
    """The code to follow. `callees` are the names of what branches lead out to, "" for one that is
    not known; `entry` is the word where `name` starts."""

    words: Sequence[int]
    is_code: Sequence[bool]
    entries: Sequence[int]
    jumps: Mapping[int, Sequence[int]]
    callees: Mapping[int, str]
    name: str
    entry: int

    @cached_property
    def anywhere(self) -> list[int]:
        return leaders_after_jumps(self.words, self.is_code)

    @cached_property
    def arguments(self) -> range:
        """The registers that a function whose name does not tell reads before it writes them."""
        found, states, work = 2, {}, [(self.entry, frozenset(_ARGUMENTS))]
        while work:
            index, untouched = work.pop()
            if not 0 <= index < len(self.words) or not self.is_code[index]:
                continue
            if untouched <= states.get(index, frozenset()):
                continue
            states[index] = untouched = untouched | states.get(index, frozenset())
            word = self.words[index]
            found = max(found, *read_registers(word) & untouched, found)
            if not _MILLICODE.fullmatch(self.callees.get(index, "")):
                untouched -= set(written_registers(word))
            work += [(at, untouched) for at in successors(self.words, index, self.jumps, self.anywhere)]
        return range(3, found + 1)

    @cached_property
    def _slots(self) -> tuple[frozenset[int], int]:
        """(where the stack is loaded from, the lowest place there whose address is taken)."""
        loaded, taken = set(), 1 << 15
        for index, word in enumerate(self.words):
            if not self.is_code[index] or word >> 16 & 31 != 1:
                continue
            if word >> 26 in (32, 58):
                loaded.add(word & (0xFFFF if word >> 26 == 32 else 0xFFFC))
            elif word >> 26 == 14 and word >> 21 & 31 != 1:
                taken = min(taken, max(signed(word & 0xFFFF, 16), 0))
        return frozenset(loaded), taken

    def is_put_aside(self, word: int) -> bool:
        """Whether a store on the stack only keeps a register for later. If nothing loads it again
        it is an argument, and if an address below it is taken it can be part of a structure."""
        at = word & (0xFFFF if word >> 26 == 36 else 0xFFFC)
        loaded, taken = self._slots
        return word >> 26 in (36, 62) and bool(loaded & {at, at + 4}) and not taken <= at < 1 << 15


def use_of(
    routine: Routine, index: int, own: Set[int], is_inside: Callable[[int], bool], is_before: bool = False
) -> str:
    """What becomes of the address that instruction `index` makes.

    `own` are the instructions that make other addresses from the same variable. `is_inside` tells
    whether so many bytes behind the address is in that variable. `is_before` is for an address
    below it, to which an index is still added: that is how `s_a[i - 4]` can be made.
    """
    return _Follower(routine, index, own, is_inside, is_before).run()


class _Follower:
    def __init__(self, routine: Routine, index: int, own: Set[int], is_inside, is_before: bool) -> None:
        self._routine, self._index, self._own = routine, index, own
        self._is_inside, self._is_before = is_inside, is_before
        self._escapes, self._has_strangers = False, False
        self._is_used, self._is_perhaps_passed = False, False
        self._states: dict[int, _State] = {}
        self._work: list[int] = []

    def run(self) -> str:
        routine = self._routine
        found = signature_of(routine.name)
        self._returns = found is None or found.returns != NOTHING
        for entry in {*routine.entries, routine.entry}:
            state = dict.fromkeys((*_ARGUMENTS, *range(_FLOATS + 1, _FLOATS + 1 + PLACES)), _PERHAPS)
            if entry == routine.entry and found:
                floats = found.arguments.count(FLOAT)
                state = dict.fromkeys((*found.registers, *range(_FLOATS + 1, _FLOATS + 1 + floats)), _SET)
            elif entry == routine.entry:
                state |= dict.fromkeys(routine.arguments, _SET)
            self._reach(entry, state)
        while self._work and not self._escapes:
            index = self._work.pop()
            state = dict(self._states[index])
            self._step(index, routine.words[index], state)
            for following in successors(routine.words, index, routine.jumps, routine.anywhere):
                self._reach(following, state)
        if self._is_perhaps_passed and not self._is_used:  # it was not made for nothing
            return ESCAPES
        return ESCAPES if self._escapes else COMPARED if self._has_strangers else BOUNDS

    def _reach(self, index: int, state: _State) -> None:
        if not 0 <= index < len(self._routine.words) or not self._routine.is_code[index]:
            return
        known = self._states.get(index)
        merged = dict(state) if known is None else {
            place: known.get(place, NOWHERE) | state.get(place, NOWHERE) for place in known.keys() | state.keys()
        }  # fmt: skip
        if merged != known:
            self._states[index] = merged
            self._work.append(index)

    def _refuse(self, facts: _Facts, wrong: Set[int]) -> None:
        self._escapes |= bool(facts & wrong)

    # --- one instruction ---------------------------------------------------------------------

    def _step(self, index: int, word: int, state: _State) -> None:
        """Take account of an instruction. `made` is what its result register holds then."""
        opcode, rd, ra, rb = word >> 26, word >> 21 & 31, word >> 16 & 31, word >> 11 & 31
        if opcode in (16, 18, 19):
            self._branch(index, word, state)
            return
        made: dict[int, _Facts] = {}
        based = state.get(ra, NOWHERE) if ra or opcode in _WITH_R0 else _SET
        if index == self._index:
            made[rd] = frozenset({_LIMIT})
        elif index in self._own:
            made[rd] = frozenset({_OWN})
        elif moved := copied_register(word):
            made[moved[0]] = state.get(moved[1], NOWHERE)
        elif opcode in (12, 13, 14, 15):
            made[rd] = self._moved(based, signed(word & 0xFFFF, 16) << 16 * (opcode == 15))
        elif opcode in (10, 11):
            self._compared(based, NOWHERE)
        elif opcode in _LOADS or opcode in _STORES_D:
            self._memory(word, state, based, made)
        elif opcode == 31:
            self._extended(word, state, made)
        elif opcode == 4 and word & 3 == 3 and not word & 0x30:
            self._reached(based | state.get(rb, NOWHERE), bool(ra))
        elif opcode in (20, 21, 23, 30):
            source = state.get(rd, NOWHERE)
            whole = opcode == 21 and word & 0xFFFE == 0x3E or opcode == 30 and word & 0xFFFE == 0x20
            is_put_in = opcode == 20 or opcode == 30 and word >> 2 & 7 == 3  # beside bits that stay
            made[ra] = source if whole else self._shifted(source | based if is_put_in else source)
        elif opcode in (7, 8):
            made[rd] = self._shifted(based) if opcode == 7 else self._mixed(based, frozenset())
        elif opcode in range(24, 30):
            made[ra] = self._mixed(state.get(rd, NOWHERE), frozenset())
        self._write(word, state, made)

    def _write(self, word: int, state: _State, made: Mapping[int, _Facts]) -> None:
        written = written_registers(word)
        for register in written:
            state[register] = _SET
        for place in made.keys() & set(written):
            facts = made[place]
            state[place] = facts - NOWHERE | _SET if facts & NOWHERE else facts
        opcode, extended = word >> 26, word >> 1 & 0x3FF
        if opcode in range(48, 52) or opcode in (59, 63) or opcode == 31 and extended in _FLOAT_LOADS_X:
            state[_FLOATS + (word >> 21 & 31)] = _SET
        if 1 in written:  # another frame
            for place in [place for place in state if place >= SLOT]:
                del state[place]

    def _moved(self, facts: _Facts, distance: int) -> _Facts:
        moved = _OWN if self._is_inside(distance) else _MOVED
        return frozenset(moved if fact == _LIMIT else fact for fact in facts)

    def _shifted(self, facts: _Facts) -> _Facts:
        """What is left of a distance is a number. Bits of the address itself tell where it is."""
        self._refuse(facts, _ADDRESSES | {_INDEX})
        return _SET

    def _mixed(self, first: _Facts, second: _Facts) -> _Facts:
        self._refuse(first | second, _TOLD)
        return frozenset({_DISTANCE}) if _DISTANCE in first | second else _SET

    def _compared(self, first: _Facts, second: _Facts) -> None:
        self._is_used |= bool((first | second) & _TOLD)
        for one, other in ((first, second), (second, first)):
            if one & _TOLD and not (other and other <= _RELATED | {_DISTANCE}):
                self._has_strangers = True

    def _reached(self, facts: _Facts, is_sum: bool) -> None:
        """An address is made of these registers, and something is there. Without a sum it is what one
        of them holds, and nothing brings that into the variable."""
        self._refuse(facts, _TRACKED - _ADDRESSES if self._is_before and is_sum else _TRACKED)

    def _memory(self, word: int, state: _State, based: _Facts, made: dict[int, _Facts]) -> None:
        opcode, rd, ra = word >> 26, word >> 21 & 31, word >> 16 & 31
        is_wide = opcode in (58, 62)
        at = word & (0xFFFC if is_wide else 0xFFFF)
        if opcode in _STORES_D and opcode not in range(52, 56):
            kept = [state.get(place, NOWHERE) for place in (range(rd, 32) if opcode == 47 else (rd,))]
            if not (ra == 1 and self._routine.is_put_aside(word)):
                self._refuse(frozenset().union(*kept), _TOLD)
        if ra == 1:
            if opcode == 32:
                made[rd] = state.get(SLOT + at, _SET)
            elif opcode == LOAD_WIDE and not word & 3:
                halves = state.get(SLOT + at, _SET) | state.get(SLOT + at + 4, _SET)  # two stores can fill it
                made[rd] = state.get(WIDE + at, halves)
            elif opcode in STORES:
                put_aside(state, word)
            return
        if not self._is_inside(signed(at, 16)):  # of what is only partly in it the check of places tells
            self._refuse(based, {_LIMIT})
        self._refuse(based, _TRACKED - {_LIMIT})
        if opcode in _UPDATES or is_wide and word & 3 == 1:
            made[ra] = self._moved(based, signed(at, 16))

    def _extended(self, word: int, state: _State, made: dict[int, _Facts]) -> None:
        rd, ra, rb, extended = word >> 21 & 31, word >> 16 & 31, word >> 11 & 31, word >> 1 & 0x3FF
        source, first, second = (state.get(place, NOWHERE) for place in (rd, ra, rb))
        if extended in _REACHES:
            first = first if ra else _SET
            if extended in _STORES_X:
                self._refuse(source, _TOLD)
            self._reached(first | second, bool(ra))
            if _OWN in first | second or self._is_before and (first | second) & _ADDRESSES:
                made[ra] = frozenset({_OWN})
        elif extended in (0, 32, 4, 68):
            self._compared(first, second)
        elif extended & 0x1FF in (8, 40):
            made[rd] = self._difference(second, first)
        elif extended & 0x1FF in (10, 266):
            made[rd] = self._sum(first, second)
        elif extended & 0x1FF == 136 and ra == rb:  # only the carry is in it
            made[rd] = _SET
        elif extended & 0x1FF == 104:
            self._refuse(first, _ADDRESSES)
            made[rd] = first
        elif extended & 0x1FF in _PRODUCTS:
            made[rd] = self._shifted(first | second)
        elif extended in _SHIFTS:
            is_fixed = extended in (824, 826, 827)
            made[ra] = self._shifted(source if is_fixed else source | second)
        elif extended == 986:  # extsw
            made[ra] = source
        elif extended in (26, 58):  # whether it is zero
            self._compared(source, NOWHERE)
            made[ra] = _SET
        elif extended == 316:
            self._compared(source, second)
            made[ra] = _SET
        elif extended == 467:
            self._shifted(source)
        elif extended not in _NO_SOURCE:
            made[ra] = made[rd] = self._mixed(source | first, second)

    def _difference(self, one: _Facts, other: _Facts) -> _Facts:
        """`one` minus `other`."""
        self._is_used |= bool((one | other) & _ADDRESSES)
        found = set()
        if one & _ADDRESSES:
            found.add(_DISTANCE if other <= _RELATED else _LEFT)
        if other & _ADDRESSES:
            found.add(_DISTANCE if one <= _RELATED else _INDEX)
        if self._is_before and _LEFT in found:  # an index is taken off it
            found = found - {_LEFT} | {_OWN}
        if _OWN in one:
            found.add(_DISTANCE if other & _RELATED else _OWN)
        found |= (one | other) & {_DISTANCE, _LEFT, _INDEX}
        return frozenset(found) or _SET

    def _sum(self, first: _Facts, second: _Facts) -> _Facts:
        both = first | second
        if self._is_before and both & _ADDRESSES:
            both = both - _ADDRESSES | {_OWN}
        self._refuse(both, _TOLD | ({_DISTANCE} if _OWN in both else set()))
        return frozenset(both & {_OWN, _DISTANCE}) or _SET

    # --- calls and returns -------------------------------------------------------------------

    def _branch(self, index: int, word: int, state: _State) -> None:
        opcode, is_call = word >> 26, bool(word & 1)
        extended = word >> 1 & 0x3FF
        if opcode == 19 and extended not in (16, 528):
            return
        callee = self._routine.callees.get(index)
        routine = _MILLICODE.fullmatch(callee or "")
        if routine and routine[1] == "save":
            return
        is_return = opcode == 19 and extended == 16 and not is_call or routine is not None
        leaves = opcode == 19 and extended == 528 and index not in self._routine.jumps
        if is_return:
            if self._returns:
                self._refuse(state.get(3, NOWHERE), _TOLD)
        elif is_call or leaves or callee is not None:
            passed, perhaps = self._passed(callee or "", state)
            for register in passed:
                self._refuse(state.get(register, NOWHERE), _TOLD)
            self._is_perhaps_passed |= any(state.get(register, NOWHERE) & _TOLD for register in perhaps)
        if is_call:
            for place in (*written_registers(word), *range(_FLOATS, _FLOATS + 14)):
                state.pop(place, None)
            state[3] = _SET
            returned = signature_of(callee or "")
            if returned is None or returned.returns == FLOAT:  # a structure of one float is in r3
                state[_FLOATS + 1] = _SET

    def _passed(self, callee: str, state: _State) -> tuple[list[int], list[int]]:
        """The registers with the arguments of a call, and those that may have some. If the name does
        not tell, they are those from r3 on that have been given a value; one can be left out for
        each floating-point argument; a vector takes no place. What the caller was given can be
        passed on in its place, and so can what has no value at all, so beyond a register that may
        hold such a thing nothing is sure."""
        if found := signature_of(callee):
            return sorted(found.registers), []
        passed, perhaps, floats, is_sure = [], [], _FLOATS + 1, True
        for register in _ARGUMENTS:
            facts, number = state.get(register, NOWHERE), state.get(floats, NOWHERE)
            if facts - _PERHAPS:
                (passed if is_sure else perhaps).append(register)
            elif number - _PERHAPS:
                floats += 1
            else:
                is_sure = False
        return passed, perhaps
