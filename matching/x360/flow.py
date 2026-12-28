"""Which `lis` gives the upper half of each split address in a piece of Xbox 360 code.

The compiler moves the two halves of an address apart, shares one upper half between several lower
ones, and copies it between registers and the stack. So both are followed along every path.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable, Mapping, Sequence

VOLATILE = (0, *range(3, 13))
_NOP = 0x60000000
SLOT = 1 << 16  # with an offset from r1: a word on the stack, where registers are put aside
WIDE = 1 << 17  # the same for eight bytes at once
STORES = frozenset({36, 38, 44, 47, 52, 54, 62})
UNKNOWN = -1  # a register that some path gives another value
NOWHERE = frozenset({UNKNOWN})
LOAD_WIDE = 58

_LOAD_31 = frozenset({19, 20, 21, 23, 83, 84, 87, 279, 339, 341, 343, 371, 532, 534, 595, 659, 790})
_LOAD_UPDATE_31 = frozenset({53, 55, 119, 311, 373, 375})
_UPDATE_31 = frozenset({181, 183, 247, 439, 567, 631, 695, 759})
_ARITHMETIC_31 = frozenset({8, 9, 10, 11, 40, 73, 75, 104, 136, 138, 200, 202, 232, 233, 234, 235,
                            266, 457, 459, 489, 491})  # fmt: skip
_LOGIC_31 = frozenset({24, 26, 27, 28, 58, 60, 124, 284, 316, 412, 444, 476, 536, 539, 792, 794,
                       824, 826, 827, 922, 954, 986})  # fmt: skip
_TO_RA, _TO_RD = frozenset({20, 21, 23, *range(24, 31)}), frozenset({7, 8, 12, 13, 14, 15, 32, 34, 40, 42})
_LOAD_UPDATE, _UPDATE = frozenset({33, 35, 41, 43}), frozenset({37, 39, 45, 49, 51, 53, 55})


def signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value >> (bits - 1) & 1 else value


def written_registers(word: int) -> tuple[int, ...]:
    """The general registers that an instruction changes; a call changes the volatile ones."""
    opcode, rd, ra = word >> 26, word >> 21 & 31, word >> 16 & 31
    if word == _NOP:
        return ()
    if opcode in _TO_RD:
        return (rd,)
    if opcode in _TO_RA:
        return (ra,)
    if opcode in _LOAD_UPDATE:
        return rd, ra
    if opcode in _UPDATE:
        return (ra,)
    if opcode in (16, 18, 19):
        branches = opcode != 19 or word >> 1 & 0x3FF in (16, 528)
        return VOLATILE if word & 1 and branches else ()
    if opcode == 58:
        return (rd, ra) if word & 3 == 1 else (rd,)
    if opcode == 62:
        return (ra,) if word & 3 == 1 else ()
    if opcode == 46:  # lmw
        return tuple(range(rd, 32))
    if opcode != 31:
        return ()
    extended = word >> 1 & 0x3FF
    if extended in (533, 597):  # string loads
        return tuple(range(32))
    if extended in _LOAD_31 or extended & 0x1FF in _ARITHMETIC_31:
        return (rd,)
    if extended in _LOAD_UPDATE_31:
        return rd, ra
    return (ra,) if extended in _UPDATE_31 or extended in _LOGIC_31 else ()


def read_registers(word: int) -> set[int]:
    """The general registers that an instruction can read; for a few that it does not, too."""
    opcode, rd, ra, rb = word >> 26, word >> 21 & 31, word >> 16 & 31, word >> 11 & 31
    if opcode in (7, 8, 10, 11, 12, 13, 14, 15, *range(32, 56), 58, 62):
        based = {ra} - {0}
        return based | {rd} if opcode in (36, 37, 38, 39, 44, 45, 47, 62) else based
    if opcode in (20, 21, 23, *range(24, 31)):
        return {rd, ra} if opcode == 20 else {rd, rb} if opcode == 23 else {rd}
    if opcode != 31:
        return set()
    own = {rd} - set(written_registers(word))
    return own | ({ra} if word >> 1 & 0x3FF in (824, 826, 827) else {ra, rb})


def copied_register(word: int) -> tuple[int, int] | None:
    """(to, from) of an instruction that only copies a register: `mr`, `ori` or `addi` with 0."""
    opcode, rd, ra = word >> 26, word >> 21 & 31, word >> 16 & 31
    if opcode == 31 and word & 0x7FF == 0x378 and rd == word >> 11 & 31 or opcode == 24 and not word & 0xFFFF:
        return ra, rd
    return (rd, ra) if opcode == 14 and ra and not word & 0xFFFF else None


def put_aside(state: dict[int, frozenset[int]], word: int) -> None:
    """A store relative to r1: what was in its place is gone, and `stw` and `std` put a register there."""
    opcode, source, at = word >> 26, word >> 21 & 31, word & 0xFFFF
    size = 4 * (32 - source) if opcode == 47 else 8
    at &= ~3 if opcode == 62 else ~0
    kept = state.get(source)
    for place in range(at - 7, at + size):
        state.pop(WIDE + place, None)
        if place > at - 4:
            state.pop(SLOT + place, None)
    if kept and opcode == 36:
        state[SLOT + at] = kept
    elif kept and opcode == 62 and not word & 3:
        state[WIDE + at] = state[SLOT + at + 4] = kept  # the lower word is the second one


def leaders_after_jumps(words: Sequence[int], is_code: Sequence[bool]) -> list[int]:
    """Where code that nothing falls into can start."""
    found, open_end = [], True
    for index, word in enumerate(words):
        if is_code[index] and open_end:
            found.append(index)
        if is_code[index]:
            returns = word >> 26 == 19 and word >> 21 & 0x14 == 0x14
            open_end = not word & 1 and (word >> 26 == 18 or returns)
    return found


def successors(
    words: Sequence[int], index: int, jump_targets: Mapping[int, Iterable[int]], anywhere: Iterable[int]
) -> Iterable[int]:
    """Where control can be after an instruction, which may be outside. A jump that `jump_targets`
    does not have can lead to all of `anywhere`."""
    word = words[index]
    opcode, always = word >> 26, word >> 21 & 0x14 == 0x14
    if opcode == 18 and not word & 1:
        return (index + signed(word & 0x03FFFFFC, 26) // 4,)
    if opcode == 19 and always and not word & 1 and word >> 1 & 0x3FF in (16, 528):
        return jump_targets.get(index, anywhere) if word >> 1 & 0x3FF == 528 else ()
    if opcode == 16 and not word & 1:
        return index + signed(word & 0xFFFC, 16) // 4, index + 1
    return (index + 1,)


def upper_halves(
    words: Sequence[int],
    is_code: Sequence[bool],
    highs: Iterable[int],
    lows: Mapping[int, int],
    entries: Iterable[int],
    jump_targets: Mapping[int, Iterable[int]],
    is_partial: bool = False,
) -> dict[int, frozenset[int]]:
    """For each lower half, the upper halves that its base register can hold.

    All places are indices of words. `lows` maps an instruction to its base register, and
    `jump_targets` maps a `bctr` to where it leads; one that is missing may lead anywhere. A
    lower half with a register that may hold something else has an empty set, or with `is_partial`
    those of the paths on which it does not.
    """
    highs, entries = set(highs), list(entries)
    anywhere = leaders_after_jumps(words, is_code)
    states: dict[int, dict[int, frozenset[int]]] = {}
    work: list[int] = []

    def reach(index: int, state: dict[int, frozenset[int]]) -> None:
        if not 0 <= index < len(words) or not is_code[index]:
            return
        known = states.get(index)
        if known is None:
            states[index] = dict(state)
            work.append(index)
            return
        merged = {
            register: known.get(register, NOWHERE) | state.get(register, NOWHERE)
            for register in known.keys() | state.keys()
        }
        if merged != known:
            states[index] = merged
            work.append(index)

    for entry in entries:
        reach(entry, {})
    found: dict[int, set[int]] = defaultdict(set)
    while work:
        index = work.pop()
        state, word = dict(states[index]), words[index]
        if index in lows:
            found[index] |= state.get(lows[index], NOWHERE)
        opcode, copied, target = word >> 26, None, word >> 21 & 31
        base = word >> 16 & 31
        if (moved := copied_register(word)) and index not in lows:
            target, copied = moved[0], state.get(moved[1])
        elif opcode == 32 and base == 1:
            copied = state.get(SLOT + (word & 0xFFFF))
        elif opcode == 58 and base == 1 and not word & 3:  # ld
            copied = state.get(WIDE + (word & 0xFFFC))
        elif opcode in STORES and base == 1:
            put_aside(state, word)
        for register in written_registers(word):
            state.pop(register, None)
        if index in highs:
            state[word >> (16 if opcode in _TO_RA else 21) & 31] = frozenset({index})
        elif copied:
            state[target] = copied
        if 1 in written_registers(word):  # another frame
            state = {place: known for place, known in state.items() if place < SLOT}
        for following in successors(words, index, jump_targets, anywhere):
            reach(following, state)
    return {
        index: frozenset(own) - NOWHERE if is_partial or UNKNOWN not in own else frozenset()
        for index, own in ((index, found.get(index, set())) for index in lows)
    }
