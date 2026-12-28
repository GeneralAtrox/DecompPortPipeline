"""What a SuperH function puts on its stack, and whether code behind it is only its unused end.

SHC writes the end of a function once more behind one that jumps out before it gets there: it gives
the stack back, then the registers in the opposite order, and returns. No branch leads to it. Such
code is told from another function by the start of the one in front of it, which it must undo.
"""
from __future__ import annotations

from typing import Callable, NamedTuple, Sequence

from arch.sh_code import Reach
from arch.sh_insns import NOP, RTS, branch_of, pool_load, sign_extend
from arch.sh_values import written

LONGEST_PADDING = 32
_STACK, _SAVED = 15, range(8, 15)  # r8 to r14 are the registers that a function must give back
_SPECIAL = {0x4F02: 0x4F06, 0x4F12: 0x4F16, 0x4F22: 0x4F26}  # sts.l and lds.l of mach, macl and pr
_JUMPS = ("bra", "jmp", "braf")

Read = Callable[[int, int], "int | None"]


class Frame(NamedTuple):
    """`restores` are the instructions that give the registers back, in their order, and `size` is
    how far r15 moves besides that."""

    restores: tuple[int, ...]
    size: int


class _Stack:
    """How code moves r15 by numbers, also by those that it loads or has in a register."""

    def __init__(self, read: Read) -> None:
        self._read = read
        self._numbers: dict[int | None, int] = {}

    def moved(self, word: int, pc: int) -> int:
        """By how much the instruction moves r15, but for what it stores or loads there."""
        kind, register = word & 0xF00F, word >> 4 & 15
        if word >> 8 == 0x7F:
            return sign_extend(word, 8)
        if kind in (0x300C, 0x3008) and word >> 8 & 15 == _STACK and register in self._numbers:
            return self._numbers[register] * (1 if kind == 0x300C else -1)
        self._numbers.pop(written(word), None)
        load = pool_load(word, pc)
        if load and load.width and (value := self._read(load.address, load.width)) is not None:
            self._numbers[load.register] = sign_extend(value, 8 * load.width)
        elif word >> 12 == 0xE:
            self._numbers[word >> 8 & 15] = sign_extend(word, 8)
        return 0


def frame_of(reach: Reach, read: Read) -> Frame:
    """What the function saves up to its first branch and in the delay slot of that. A register that
    is stored a second time is an argument of a call."""
    restores, size, pc, stack, is_last = [], 0, reach.entry, _Stack(read), False
    while pc in reach.code and (word := read(pc, 2)) is not None:
        size -= min(stack.moved(word, pc), 0)
        restore = _SPECIAL.get(word)
        if word & 0xFF0F == 0x2F06 and word >> 4 & 15 in _SAVED:
            restore = 0x60F6 | (word >> 4 & 15) << 8
        if restore and restore not in restores:
            restores.insert(0, restore)
        branch = branch_of(word, pc)
        if is_last or branch and not branch.delayed:
            break
        pc, is_last = pc + 2, branch is not None
    return Frame(tuple(restores), size)


def is_unused_end(reach: Reach, before: int, first: int, words: Sequence[int], read: Read) -> bool:
    """Whether `words`, which nothing reaches at `first`, are the end of the function in front of
    them, whose last instruction but for a delay slot is at `before`. That jumps or returns. An end
    that undoes nothing could be a function of its own, so it counts only behind a jump, and only if
    the function returns somewhere else. A number that is loaded must be for r15: else the code
    gives back a value, as a function does."""
    if before not in reach.code or before + 2 not in reach.slots or RTS not in words[:-1]:
        return False
    last, at = branch_of(read(before, 2) or 0, before), words.index(RTS)
    frame, slot, behind = frame_of(reach, read), words[at + 1], words[at + 2 :]
    if last is None or last.kind not in (*_JUMPS, "rts") or last.kind == "rts" and not any(frame):
        return False
    if not any(read(pc, 2) == RTS for pc in reach.code):
        return False
    known = {(ref.address, ref.width) for ref in reach.refs}
    stack, size, restores = _Stack(read), 0, []
    loaded: set[int] = set()  # registers with a number that r15 has not got yet
    for index, word in enumerate([*words[:at], *([slot] if slot != NOP else [])]):
        pc = first + 2 * index
        load, moved = pool_load(word, pc), 0 if restores else stack.moved(word, pc)
        if moved > 0 and word >> 8 == 0x7F:
            size += moved
        elif moved > 0 and word & 0xF00F == 0x300C and word >> 4 & 15 in loaded:
            size += moved
            loaded.remove(word >> 4 & 15)
        elif (
            not restores and load and load.width and load.register not in (*_SAVED, _STACK, *loaded)
            and (load.address, load.width) in known
        ):  # fmt: skip
            loaded.add(load.register)  # a number for r15, which the function has too
        else:
            restores.append(word)
    is_padded = set(behind) <= {0, NOP} and 2 * len(behind) < LONGEST_PADDING
    return Frame(tuple(restores), size) == frame and is_padded and not loaded
