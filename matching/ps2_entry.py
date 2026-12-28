"""Conditional evidence for ordinary returning R5900 calls into overlapping text.

Assume an independent function entry, a fresh link in $ra, no prearranged
saved registers or stack frame, and standard register preservation. Alternate
entries, nonreturning calls and private conventions may violate these assumptions.
Never use these findings to change an OverlayCall.owner or a byte verdict.
"""
from dataclasses import dataclass

from arch.mips_r5900 import RA, SP, flow, is_valid, jump_target, low16, written
from formats.ps2 import Ps2Part, Ps2Program
from matching.ps2_overlay import OverlayCall, _complete, executable_owners


@dataclass(frozen=True)
class Conflict:
    pc: int
    register: int
    reason: str


# Only inspect instructions whose register sources are understood here.
_FULL_LOADS = {30, 32, 33, 35, 36, 37, 39, 55}
_STORES = {31, 40, 41, 43, 63}
_ALU = {0, 2, 3, 4, 6, 7, 0x14, 0x16, 0x17, 0x21, 0x23, 0x24, 0x25,
        0x26, 0x27, 0x2a, 0x2b, 0x2d, 0x2f, 0x38, 0x3a, 0x3b, 0x3c, 0x3e, 0x3f}
_PRESERVED = {*range(16, 24), 30, RA}


def entry_conflict(part: Ps2Part, address: int) -> Conflict | None:
    """Look for a contradiction on a bounded straight-line entry prefix.

    Once a preserved register is read, assume its value could be recoverable.
    Stop at unknown operations and branches. JR RA executes its delay slot.
    """
    if not part.text or address % 4 or address < max(part.va, part.text[0]):
        return None
    end = min(address + 64, part.text[1], part.stored_end)
    if end < address + 4:
        return None
    unseen = _PRESERVED.copy()
    depth = 0
    returning = False
    for i, word in enumerate(part.words(address, end & ~3)):
        pc = address + 4*i
        if not is_valid(word):
            return None
        op, rs, rt, fn = word >> 26, word >> 21 & 31, word >> 16 & 31, word & 63
        action = flow(word)
        if returning and action:
            return None
        if action == "return":
            returning = True
            unseen.discard(RA)
            continue
        if op == 3 or (op == 0 and fn == 9 and written(word) == RA):
            if RA in unseen and (op == 3 or rs != RA):
                return Conflict(pc, RA, "call before link save")
            return None
        if action:
            return None
        if (op == 0 and fn in _ALU) or op in _STORES:
            unseen.difference_update((rs, rt))
        elif op in _FULL_LOADS or op in (9, 10, 11, 12, 13, 14, 15, 25, 49, 54, 57, 62):
            unseen.discard(rs)
        else:
            return None
        dst = written(word)
        if dst == SP:
            if rs != SP or op not in (9, 25):
                return None
            depth -= low16(word)
            if depth < 0:
                return Conflict(pc, SP, "stack released beyond entry")
        if dst in unseen:
            return Conflict(pc, dst, "preserved register overwritten before use")
        if returning:
            break
    return None


@dataclass(frozen=True)
class CallEvidence:
    likely: int | None
    conflicts: dict[int, Conflict]


def assess_call(program: Ps2Program, call: OverlayCall, verified: set[tuple[int, int]],
                interiors: set[tuple[int, int]]) -> CallEvidence:
    """Require independent interior evidence and an ABI conflict for every rival."""
    candidates = executable_owners(program, call.address)
    if (call.owner is not None or not call.sites or not _complete(program)
            or call.address in program.main or len(set(call.sites)) != len(call.sites)
            or candidates != call.candidates or len(candidates) < 2):
        return CallEvidence(None, {})
    for pc in call.sites:
        if pc % 4 or pc < program.main.va or pc + 4 > program.main.stored_end:
            return CallEvidence(None, {})
        word, = program.main.words(pc, pc + 4)
        if word >> 26 != 3 or jump_target(word, pc) != call.address:
            return CallEvidence(None, {})
    conflicts = {}
    for i in candidates:
        part = program.part(str(i))
        key = i, call.address
        conflict = entry_conflict(part, call.address)
        if conflict and key in interiors and key not in verified:
            conflicts[i] = conflict
    possible = set(candidates) - conflicts.keys()
    if len(possible) == 1:
        i = possible.pop()
        key = i, call.address
        part = program.part(str(i))
        if (key in verified and key not in interiors and part.text and call.address % 4 == 0
                and call.address + 4 <= min(part.stored_end, part.text[1])
                and not entry_conflict(part, call.address)):
            return CallEvidence(i, conflicts)
    return CallEvidence(None, conflicts)
