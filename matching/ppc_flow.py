"""Where a value in a 32-bit PowerPC function was written, along every way that leads to its use.

A `Flow` follows the branches of one function, not the order of its words: what stands ahead of an
instruction but ends in `blr` never comes to it. Where a `bctr` leads is not in the code, so the
caller says. What an instruction may write is said in full, and of one that is not known, more.
"""
from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from functools import lru_cache

CTR = 32  # as a register, behind r0 to r31
ENTRY = -1  # in place of an instruction: the value was there when the function was called
_CALL = frozenset({0, *range(3, 13), CTR})  # what a call may leave anything in
_ALL = frozenset(range(33))
_TO_CTR = 9 << 16  # mtspr CTR, rS: the field of the special register

# Opcode 31, by what is written: rA, rA by an update, nothing, rD and rA, and rD alone.
_LOGIC = {24, 26, 28, 60, 124, 284, 316, 412, 444, 476, 536, 792, 824, 922, 954}
_UPDATES = {183, 247, 439, 567, 631, 695, 759}  # stwux stbux sthux lfsux lfdux stfsux stfdux
_NONE = {
    0, 32, 4, 144, 146, 210, 242, 467, 512,  # cmp cmpl tw mtcrf mtmsr mtsr mtsrin mtspr mcrxr
    150, 151, 215, 407, 438, 661, 662, 725, 918,  # stwcx. stwx stbx sthx ecowx stsw* stwbrx sthbrx
    535, 599, 663, 727, 983,  # lfsx lfdx stfsx stfdx stfiwx
    54, 86, 246, 278, 470, 758, 1014, 982, 598, 854, 306, 566, 370,  # dcb* icbi sync eieio tlb*
}  # fmt: skip
_LOADS_WITH_UPDATE = {55, 119, 311, 375}  # lwzux lbzux lhzux lhaux
_INTO_D = {
    20, 23, 87, 279, 343, 310, 534, 790,  # lwarx lwzx lbzx lhzx lhax eciwx lwbrx lhbrx
    19, 83, 339, 371, 595, 659,  # mfcr mfmsr mfspr mftb mfsr mfsrin
    11, 75,  # mulhwu mulhw
    *(base + overflow for overflow in (0, 512) for base in (
        8, 10, 40, 104, 136, 138, 200, 202, 232, 234, 235, 266, 459, 491,
    )),
}  # fmt: skip


@lru_cache(maxsize=4096)
def written(word: int) -> frozenset[int]:
    """The general registers, and CTR, that an instruction may write."""
    opcode, first, second = word >> 26, word >> 21 & 31, word >> 16 & 31
    if opcode in (16, 18) or opcode == 19 and word >> 1 & 0x3FF in (16, 528):
        counts = opcode != 18 and not first & 4  # `bdnz` and its like
        return _CALL if word & 1 else frozenset({CTR} if counts else ())
    if opcode == 31:
        return _written_31(word, first, second)
    if opcode == 4:  # paired singles: psq_lux and psq_stux
        return frozenset({second} if word >> 1 & 0x3F in (38, 39) else ())
    if opcode == 46:  # lmw
        return frozenset(range(first, 32))
    if 32 <= opcode <= 55:
        loaded = {first} if opcode in (32, 33, 34, 35, 40, 41, 42, 43) else set()
        return frozenset(loaded | ({second} if opcode & 1 and opcode != 47 else set()))
    if opcode in (56, 57, 60, 61):  # psq_l psq_lu psq_st psq_stu
        return frozenset({second} if opcode & 1 else ())
    if opcode in (7, 8, 12, 13, 14, 15):
        return frozenset({first})
    if opcode in (20, 21, 23) or 24 <= opcode <= 29:
        return frozenset({second})
    if opcode in (3, 10, 11, 19, 59, 63):  # twi, compares, condition registers, floats
        return frozenset()
    return _CALL if opcode == 17 else _ALL  # sc


def _written_31(word: int, first: int, second: int) -> frozenset[int]:
    extended = word >> 1 & 0x3FF
    if extended == 467 and word & 0x1FF800 == _TO_CTR:
        return frozenset({CTR})
    if extended in _NONE:
        return frozenset()
    if extended in _LOGIC or extended in _UPDATES:
        return frozenset({second})
    if extended in _INTO_D:
        return frozenset({first})
    if extended in _LOADS_WITH_UPDATE:
        return frozenset({first, second})
    return _ALL  # lswx and lswi write as many as they are told


def is_jump_by_ctr(word: int) -> bool:
    """`bctr` or one with a condition, but no call."""
    return word >> 26 == 19 and word >> 1 & 0x3FF == 528 and not word & 1


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value >> bits - 1 else value


class Flow:
    """The ways through a function of these `words`; places are numbers of words.

    `relocated` has the branches whose field a linker fills in, with the place in the function that
    each leads to, or None for one that leaves it. `jumps` says where each jump by CTR may lead.
    """

    def __init__(
        self, words: Sequence[int], relocated: Mapping[int, int | None],
        jumps: Mapping[int, Collection[int]],
    ) -> None:  # fmt: skip
        self.words = words
        self._relocated, self._jumps = relocated, jumps
        self._before: dict[int, list[int]] = {0: []}  # of what can be reached
        waiting = [0] if words else []
        while waiting:
            at = waiting.pop()
            for place in self._after(at):
                if place not in self._before:
                    self._before[place] = []
                    waiting.append(place)
                self._before[place].append(at)

    def _after(self, at: int) -> set[int]:
        """Where the function may go on behind an instruction."""
        word = self.words[at]
        opcode, places = word >> 26, {at + 1}
        is_always = opcode == 18 or word >> 21 & 0x14 == 0x14
        if opcode in (16, 18) and not word & 1:
            places = set() if is_always else places
            places.add(self._branch(at, word))
        elif opcode == 19 and word >> 1 & 0x3FF in (16, 528) and not word & 1:
            places = set() if is_always else places
            places.update(self._jumps.get(at, ()))
        elif opcode == 19 and word >> 1 & 0x3FF == 50:  # rfi
            places = set()
        return {place for place in places if 0 <= place < len(self.words)}

    def _branch(self, at: int, word: int) -> int:
        if at in self._relocated:
            place = self._relocated[at]
            return ENTRY if place is None else place
        distance = _signed(word & 0x3FFFFFC, 26) if word >> 26 == 18 else _signed(word & 0xFFFC, 16)
        return ENTRY if word & 2 else at + distance // 4  # an absolute one leaves the function

    def is_reached(self, at: int) -> bool:
        return at in self._before

    def writers(self, register: int, at: int) -> frozenset[int]:
        """Each instruction whose value of the register may be the one there when `at` begins, ENTRY
        for that of the caller. Empty if nothing leads to `at`."""
        found, seen, waiting = set(), set(), [at] if at in self._before else []
        while waiting:
            place = waiting.pop()
            if not place:
                found.add(ENTRY)
            for before in self._before[place]:
                if register in written(self.words[before]):
                    found.add(before)
                elif before not in seen:
                    seen.add(before)
                    waiting.append(before)
        return frozenset(found)
