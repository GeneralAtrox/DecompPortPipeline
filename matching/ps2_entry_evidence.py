"""Static evidence against ordinary EE function entry at a shared overlay VA.

An entry conflict is conditional on a normal C/C++ calling convention.
It cannot disprove a private calling convention or an alternate entry point.
"""
from dataclasses import dataclass

from arch.mips_r5900 import flow, is_valid, jump_target, low16
from formats.ps2 import Ps2Program
from matching.ps2_overlay import OverlayCall, _complete, executable_owners


@dataclass(frozen=True)
class Conflict:
    offset: int
    word: int
    register: int
    reason: str


def entry_conflict(words):
    """Inspect a straight-line prefix up to the first transfer or unknown operation.

    Track scalar inputs only. Ignore incoming arguments, stack/global pointers,
    return address and zero. Allow saves of preserved registers and stop at
    frame setup. Never infer a missing input through a branch or call.
    """
    unknown = {2, 3, *range(12, 25), 30}
    for pos, w in enumerate(words):
        if not is_valid(w):
            break
        op, rs, rt, rd = w >> 26, w >> 21 & 31, w >> 16 & 31, w >> 11 & 31
        reason = "read before definition"
        dest = 0
        if op in (4, 5):
            if rs == rt:
                break
            reads = (rs, rt)
        elif op in (6, 7):
            reads = (rs,)
        elif flow(w):
            break
        elif op == 15:
            reads, dest = (), rt
        elif 8 <= op <= 14 or op in (24, 25):
            if op == 12 and not w & 65535:
                break
            if rs == rt == 29 and op in (9, 25) and low16(w) > 0:
                return Conflict(4 * pos, w, rs, "stack release without allocation")
            reads, dest = (rs,), rt
        elif op in (30, 32, 33, 35, 36, 37, 39, 49, 55):
            reads, dest = (rs,), 0 if op == 49 else rt
            reason = "load through undefined base"
        elif op in (31, 40, 41, 43, 57, 63):
            if rs == 29 and (16 <= rt <= 23 or rt in (30, 31)):
                break
            reads = (rs,) if op == 57 else (rs, rt)
        elif op == 0 and w & 63 in (0, 2, 3, 56, 58, 59, 60, 62, 63):
            if rs or not rd:
                break
            reads, dest = (rt,), rd
        elif op == 0 and w & 63 in (33, 35, 36, 37, 38, 39, 42, 43, 45, 47):
            if rs == rt or not rd or (w & 63 == 36 and (rs == 0 or rt == 0)):
                break
            reads, dest = (rs, rt), rd
        else:
            break
        for reg in reads:
            if reg in unknown:
                return Conflict(4 * pos, w, reg, reason)
        if dest == 29 or flow(w):
            break
        unknown.discard(dest)
    return None


@dataclass(frozen=True)
class Interval:
    start: int
    end: int


@dataclass(frozen=True)
class Inference:
    candidate: int
    excluded: dict[int, Conflict]


def infer_entry(program: Ps2Program, call: OverlayCall, verified, intervals, targets):
    """Require one verified start and independent counterevidence for every rival.

    Only consume direct calls previously checked by overlay_calls. This result
    must remain separate from OverlayCall.owner and the exact verification ledger.
    """
    va = call.address
    if call.owner is not None or not call.sites or len(call.candidates) < 2 or va % 4:
        return None
    if call.candidates != executable_owners(program, va):
        return None
    if not _complete(program) or len(set(call.sites)) != len(call.sites):
        return None
    for pc in call.sites:
        if pc % 4 or not program.main.va <= pc <= program.main.stored_end - 4:
            return None
        word, = program.main.words(pc, pc+4)
        if word >> 26 != 3 or jump_target(word, pc) != va:
            return None
    starts = [i for i in call.candidates if (i, va) in verified]
    if len(starts) != 1:
        return None
    candidate, = starts
    excluded = {}
    for i in call.candidates:
        part = program.part(str(i))
        span = intervals.get(i)
        if not part.text or not span or not (
            part.text[0] <= span.start <= va < span.end <= min(part.text[1], part.stored_end)
        ) or span.start % 4 or span.end % 4:
            return None
        conflict = entry_conflict(part.words(va, min(va+48, span.end)))
        if i == candidate:
            if conflict or span.start != va:
                return None
        elif not conflict or span.start == va or i not in targets or va in targets[i]:
            return None
        else:
            excluded[i] = conflict
    return Inference(candidate, excluded)

def overlay_targets(program: Ps2Program):
    """Block exclusions at direct jump/call destinations or aligned data pointers."""
    result = {}
    for part in program.overlays:
        if not part.text or not part.va <= part.text[0] <= part.text[1] <= part.stored_end:
            continue
        start, end = part.text
        if start % 4 or end % 4:
            continue
        targets = {jump_target(word, start + 4*j)
                   for j, word in enumerate(part.words(start, end)) if word >> 26 in (2, 3)}
        targets.update(w for w in part.words(end, part.stored_end & ~3) if start <= w < end)
        result[part.number] = frozenset(targets)
    return result
