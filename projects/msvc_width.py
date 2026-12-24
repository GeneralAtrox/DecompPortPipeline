"""How many bytes of what an instruction loads are ever used. MSVC reads a `char` or a `short` as four bytes where it
drops the rest of them later on: by a mask, or as only the low half of the result is stored.
"""
from __future__ import annotations

from bisect import bisect_left
from collections.abc import Callable, Iterator, Mapping, Sequence

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from arch.base import DecoderPool
from projects.msvc_state import WHOLE, whole

_DECODERS = DecoderPool(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
# Those of which the low bytes hang on nothing but the low bytes of what goes in.
_LOW_BY_LOW = frozenset("mov add sub and or xor not neg inc dec lea shl".split())
_LOADS = frozenset("mov add sub and or xor".split())  # what a field may take part in, of those
_FLAGS, _CARRY = "eflags", "carry"
_NEEDS_NO_CARRY = tuple(f"{what}{how}" for what in ("j", "set", "cmov") for how in "e ne s ns l ge le g".split())
_SHIFTS = ("shl", "shr", "sar", "rol", "ror", "rcl", "rcr", "shld", "shrd")
_LOST_IN_CALLS = ("eax", "ecx", "edx")
# {register: low bytes of it that may be used elsewhere} behind a call or a return
_Given = Callable[[capstone.CsInsn], Mapping[str, int]]


def _all_given(one: capstone.CsInsn) -> Mapping[str, int]:
    return dict.fromkeys(_LOST_IN_CALLS if one.mnemonic == "call" else ("eax", "edx"), 4)


def bytes_used(code: bytes, field: int) -> int:
    """Of the bytes that the instruction with a field reads: all, unless it loads them into a register and no way
    behind it uses more of them."""
    ones = [one for one in _DECODERS.get(detail=True).disasm(code, 0)]
    places = [one.address for one in ones]
    index = bisect_left(places, field + 1) - 1
    one = ones[index]
    is_load = one.id and one.mnemonic in _LOADS and one.operands[0].type == X86_OP_REG and one.operands[0].size == 4
    if not is_load or one.address + one.disp_offset != field:
        return max((op.size for op in one.operands), default=4) if one.id else 4
    waiting = [(index + 1, one.reg_name(one.operands[0].reg), 4)]
    waiting += [(index + 1, _FLAGS, 4)] if one.mnemonic != "mov" else []
    return _most_asked(ones, places, waiting)


def is_rest_used(ones: Sequence[capstone.CsInsn], index: int, part: str, given: _Given) -> bool:
    """Whether anything behind an instruction that only writes a part of a register uses what it leaves of it."""
    places = [one.address for one in ones]
    written = 0 if part[-1] == "h" else 1 if part[-1] == "l" else 2  # low bytes, which hold nothing of before
    return _most_asked(ones, places, [(index + 1, whole(part), 4)], given) > written


def _most_asked(
    ones: Sequence[capstone.CsInsn], places: Sequence[int], waiting: list[tuple[int, str, int]],
    given: _Given = _all_given,
) -> int:  # fmt: skip
    """How many low bytes are used at most of what is `waiting`: (what comes next, a register, bytes asked of it)."""
    most, seen = 0, set()
    while waiting and most < 4:
        here = waiting.pop()
        if here in seen:
            continue
        seen.add(here)
        if here[0] >= len(ones) or not ones[here[0]].id:
            return 4
        used, others = _used(ones[here[0]], *here[1:], given)
        most = max(most, used)
        for to in _behind(ones[here[0]]) if others else ():
            if to is None or (at := bisect_left(places, to)) == len(places) or places[at] != to:
                return 4  # nobody knows what is there
            waiting += [(at, *other) for other in others]
    return most


def _behind(one: capstone.CsInsn) -> Iterator[int | None]:
    is_jump, after = one.mnemonic[0] == "j", one.address + one.size
    if is_jump:  # one to right behind it leads to another function, whose address the linker writes
        is_told = one.operands[0].type == X86_OP_IMM and one.operands[0].imm != after
        yield one.operands[0].imm if is_told else None
    if one.mnemonic != "jmp":
        yield after


def _addressing(one: capstone.CsInsn) -> set[str]:
    """The registers that an operand in memory has in its address, those of a string instruction among them."""
    each = [register for op in one.operands if op.type == X86_OP_MEM for register in (op.mem.base, op.mem.index)]
    return {whole(one.reg_name(register)) for register in each if register}


def _used(one: capstone.CsInsn, name: str, asked: int, given: _Given) -> tuple[int, list[tuple[str, int]]]:
    """(how many low bytes of a register an instruction uses itself, what holds some of them behind it)"""
    ops = one.operands
    is_flags = name in (_FLAGS, _CARRY)
    if one.mnemonic == "call":  # no function is given flags
        is_lost = is_flags or name in _LOST_IN_CALLS
        return min(asked, given(one).get(name, 0)), [] if is_lost else [(name, asked)]
    if one.mnemonic.startswith("ret"):
        return min(asked, given(one).get(name, 0)), []
    read, written = ({one.reg_name(each) for each in names} for names in one.regs_access())
    if is_flags:
        is_used = _FLAGS in read and (name == _FLAGS or one.mnemonic not in _NEEDS_NO_CARRY)
        if _FLAGS not in written or one.mnemonic in _SHIFTS:  # by nothing leaves them as they were
            return asked if is_used else 0, [(name, asked)]
        return asked if is_used else 0, [(_CARRY, asked)] if one.mnemonic in ("inc", "dec") else []
    if one.mnemonic in ("xor", "sub") and ops[0].type == ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
        read = set()  # whatever it was, it is 0
    parts = {each for each in read if whole(each) == name}
    is_first = bool(ops) and ops[0].type == X86_OP_REG and ops[0].size == 4
    target = one.reg_name(ops[0].reg) if is_first else ""
    kept = [] if name in written else [(name, asked)]
    if not parts:
        return 0, kept
    if one.mnemonic != "lea" and name in _addressing(one):  # all of an address counts, and none of it is loaded
        return asked, kept
    if one.mnemonic in _LOW_BY_LOW and is_first and not (one.mnemonic == "shl" and ops[1].type != X86_OP_IMM):
        if one.mnemonic == "and" and ops[1].type == X86_OP_IMM and ops[1].imm > 0:
            asked = min(asked, (ops[1].imm.bit_length() + 7) // 8)
        is_moved = one.mnemonic in ("mov", "lea", "not")
        return 0, [*kept, (target, asked), *([] if is_moved else [(_FLAGS, asked)])]
    widths = [4 if each == name else 1 if each[1] == "l" else 2 for each in parts if each == name or each in WHOLE]
    return min(asked, max(widths, default=4)), kept
