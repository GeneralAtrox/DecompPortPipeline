"""Single instructions of the PlayStation 2's R5900, as far as control flow, constants and masks need them.

capstone has no R5900: it reads the 128-bit loads and stores and the multimedia instructions as
something else. Everything here works on the 32-bit word itself.
"""
from __future__ import annotations

from typing import Iterator, Literal, NamedTuple

from arch.mips import _branch as is_branch, _low as low16, jump_target as jump_target

Flow = Literal["", "branch", "goto", "call", "jump", "return", "computed", "stop"]
RETURN = 0x03E00008
SP, GP, RA = 29, 28, 31
_SPECIAL = frozenset(range(0x40)) - {1, 5, 0x0E, 0x15, 0x1C, 0x1D, 0x1E, 0x1F, 0x35, 0x37, 0x39, 0x3D}
_REGIMM = frozenset((*range(4), *range(8, 13), 14, *range(16, 20), 24, 25))
_NO_OPCODE = frozenset((19, 29, 48, 50, 52, 53, 56, 58, 59, 60, 61))
_FLOAT = frozenset((*range(8), 0x16, 0x18, 0x19, 0x1A, 0x1C, 0x1D, 0x1E, 0x1F, 0x24, 0x28, 0x29,
                    0x30, 0x32, 0x34, 0x36))  # fmt: skip
_COP0, _COP1, _COP2 = (0, 4, 8, 16), (0, 2, 4, 6, 8, 16, 20), (1, 2, 5, 6, 8, *range(16, 32))
# Loads and stores that take a 16-bit offset, and those of them that write a general register.
LOADS = frozenset((26, 27, 30, *range(32, 40), 55))
MEMORY = LOADS | {31, *range(40, 48), 49, 51, 54, 57, 62, 63}
_MMI = frozenset((0, 1, 4, 8, 9, 16, 17, 18, 19, 24, 25, 26, 27, 32, 33, 40, 41, 48, 49, 52, 54, 55, 60, 62, 63))
_NO_SHIFT = frozenset((*range(0x20, 0x30), 4, 6, 7, 0x0A, 0x0B, 0x14, 0x16, 0x17))


def is_valid(word: int) -> bool:
    """Whether the processor has such an instruction, with zero in the bits that it does not use."""
    op, rs, rt, last = word >> 26, word >> 21 & 31, word >> 16 & 31, word & 63
    if op == 0:
        if last not in _SPECIAL or last in _NO_SHIFT and word >> 6 & 31:
            return False
        return last != 8 or not word >> 6 & 0x7FFF
    if op == 1:
        return rt in _REGIMM
    if op in (6, 7, 22, 23):
        return rt == 0
    if op == 15:
        return rs == 0
    if op == 16:
        return rs in _COP0
    if op == 17:
        return rs in _COP1 and (rs != 16 or last in _FLOAT) and (rs != 20 or last == 0x20)
    if op == 18:
        return rs in _COP2
    return last in _MMI if op == 28 else op not in _NO_OPCODE


def flow(word: int) -> Flow:
    """What comes after the delay slot. `goto` is a branch that is always taken."""
    op, rs, rt = word >> 26, word >> 21 & 31, word >> 16 & 31
    if op == 0:
        if word & 63 == 8:
            return "return" if rs == RA else "computed"
        return "call" if word & 63 == 9 else ""
    if op in (2, 3):
        return "jump" if op == 2 else "call"
    if op == 1 and rt in (16, 17, 18, 19):
        return "call"
    if is_branch(word):
        always = op in (4, 20) and rs == rt or op in (1, 6, 22) and rs == 0 and (op != 1 or rt in (1, 3))
        return "goto" if always else "branch"
    return "stop" if word == 0x42000018 else ""  # eret, which has no delay slot


def branch_target(word: int, pc: int) -> int:
    return (pc + 4 + 4 * low16(word)) & 0xFFFFFFFF


def written(word: int) -> int | None:
    """The general register that an instruction changes; None for none."""
    op, last = word >> 26, word & 63
    rd, rt = word >> 11 & 31, word >> 16 & 31
    if op == 0:
        found = None if last in (8, 12, 13, 15, 0x11, 0x13, 0x29) or 0x1A <= last <= 0x1B or 0x30 <= last < 0x38 else rd
    elif op == 3 or op == 1 and rt in (16, 17, 18, 19):
        found = RA
    elif 8 <= op <= 15 or op in (24, 25) or op in LOADS:
        found = rt
    elif op in (16, 17, 18):
        found = rt if word >> 21 & 31 in (0, 1, 2) else None
    else:
        found = rd if op == 28 else None
    return found or None


def takes_frame(word: int) -> bool:
    """`addiu sp, sp, -n`, or `daddiu`."""
    return word >> 16 in (0x27BD, 0x67BD) and bool(word & 0x8000)


class Constant(NamedTuple):
    """An address that a `lui` and a second instruction give, as offsets of the two and its value."""

    high: int
    low: int
    value: int
    is_access: bool  # the second one reads or writes there, rather than computing the address


def constants(words: list[int], first: int = 0) -> Iterator[Constant]:
    """Every pair, by following each `lui` until its register changes. A label may come between the
    two, so this is what the code most probably means, not a proof."""
    if first == 0 and (guarded := guarded_address(words)) is not None:
        yield guarded
    split = {}
    live: dict[int, tuple[int, int]] = {}
    for at, word in enumerate(words, first):
        op, rs, rt = word >> 26, word >> 21 & 31, word >> 16 & 31
        if not first and op == 15 and at and words[at-1] >> 26 in (4, 5):
            pair = split_arm_address(words, at)
            if pair:
                split[pair.low // 4] = pair
        if at in split:
            yield split[at]
        elif rs in live and (op in (8, 9, 13, 24, 25) or op in MEMORY):
            place, high = live[rs]
            value = high | word & 0xFFFF if op == 13 else (high + low16(word)) & 0xFFFFFFFF
            yield Constant(4 * place, 4 * at, value, op in MEMORY)
        register, kept = written(word), None
        if op == 0 and word & 63 in (0x21, 0x2D):  # an index added to the upper half
            kept = live.get(rs) if rt not in live else live.get(rt) if rs not in live else None
        if register in live:
            del live[register]
        if register and kept:
            live[register] = kept
        if op == 15 and rt:
            live[rt] = at, (word & 0xFFFF) << 16


def guarded_address(words: list[int]) -> Constant | None:
    """Recover a split address across a two-arm leaf with an early exit.

    An ordinary conditional branch executes its LUI delay slot on both
    paths. The fallthrough clears that register in the delay slot of an
    unconditional branch to the return. Only the taken arm reaches the low
    half. Require a closed leaf and a straight-line path through integer
    shifts to the address calculation, so there is no other reaching value.
    """
    if len(words) < 7 or words[-2:] != [RETURN, 0]:
        return None
    guard, upper, skip, clear = words[:4]
    if guard >> 26 not in (1, 4, 5, 6, 7) or flow(guard) != "branch":
        return None
    if guard >> 26 == 1 and (guard >> 16 & 31) not in (0, 1):
        return None
    if branch_target(guard, 0) != 16 or upper >> 21 != 15 << 5:
        return None
    reg = upper >> 16 & 31
    if not reg or reg == RA or skip >> 16 != 0x1000:
        return None
    if branch_target(skip, 8) != (len(words) - 2) * 4:
        return None
    if clear not in ((reg << 11) | 0x21, (reg << 11) | 0x2D):
        return None
    if any(flow(w) or not is_valid(w) for w in words[4:-2]):
        return None
    for index in range(4, len(words) - 2):
        word = words[index]
        if word >> 26 in (9, 25) and (word >> 21 & 31) == reg:
            return Constant(4, 4 * index, ((upper << 16) + low16(word)) & 0xFFFFFFFF, False)
        if word >> 21 or word & 63 not in (0, 2, 3) or written(word) == reg:
            break
    return None


def split_arm_address(words: list[int], high: int) -> Constant | None:
    """Recover a delay-slot LUI shadowed by a second LUI on fallthrough.

    Both arms build separate addresses in the same register. The first arm
    must jump past the second low half. Reject alternate entries, computed
    jumps and writes on the taken path. A direct call can consume the
    address in its delay slot before transferring control.
    """
    if not 1 <= high < len(words) - 1:
        return None
    guard, upper, shadow = words[high-1:high+2]
    if guard >> 26 not in (4, 5) or flow(guard) != "branch":
        return None
    reg = upper >> 16 & 31
    if upper >> 21 != 15 << 5 or reg in (0, RA) or shadow >> 16 != upper >> 16:
        return None
    start = high + low16(guard)
    if not high + 4 <= start < len(words):
        return None
    skip = start - 2
    if words[start-1] == 0 and words[skip] >> 16 != 0x1000:
        skip -= 1
    if skip <= high + 1 or words[skip] >> 16 != 0x1000 or flow(words[skip+1]):
        return None
    for low in range(start, min(start + 3, len(words))):
        w = words[low]
        if w >> 26 == 9 and w >> 21 & 31 == reg and w >> 16 & 31 == reg:
            break
        if w >> 26 == 3:
            if low + 1 >= len(words) or words[low+1] >> 16 != (9 << 10 | reg << 5 | reg):
                return None
        elif not (w >> 26 == 9 or (w >> 26 == 0 and w & 63 == 0 and is_valid(w))):
            return None
        if written(w) == reg:
            return None
    else:
        return None
    if not low < skip + 1 + low16(words[skip]) < len(words):
        return None
    for i, w in enumerate(words):
        kind = flow(w)
        if kind in ("jump", "computed") or (kind == "call" and w >> 26 != 3):
            return None
        if kind in ("branch", "goto") and i != high-1 and skip + 1 <= i+1+low16(w) <= low:
            return None
        if i in (high-2, skip-1) and kind:
            return None
    value = (((upper & 0xffff) << 16) + low16(words[low])) & 0xffffffff
    return Constant(high * 4, low * 4, value, False)
