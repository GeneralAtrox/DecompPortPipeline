"""What single instructions of 32-bit Visual C++ code do to what the registers and the stack hold: see
`msvc_flow` for the ways through a function.
"""
from __future__ import annotations

import re
from collections.abc import Callable

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from core.schema import RelocSite
from projects.msvc_jumps import Test, keeps_flags, test_of
from projects.msvc_locals import Locals
from projects.msvc_names import CDECL, convention, stack_bytes
from projects.msvc_operands import Operands
from projects.msvc_parts import carried, halves, mixed, multiplied, shifted, signed_range, wholes_of
from projects.msvc_state import ENDLESS, REGISTERS, WHOLE, State, is_frame, is_stack, whole, writes
from projects.msvc_values import Range, Value, unknown

_LOST_IN_CALLS = ("eax", "ecx", "edx")
# What makes room on the stack for as many bytes as `eax` says. Those with a number align its end as well.
_MAKES_ROOM = re.compile(r"_*(?:chkstk|alloca_probe)(_\w+)?")
_SHIFTS = ("shl", "shr", "sar", "shld", "shrd")
_SAVED = ("ebx", "esi", "edi", "ebp")  # what a function has to give back as it was
# What is moved down by no more bits may still be further from any variable than a program is long, on both sides: that
# tells no more of an index than nothing does.
_FEWEST = 4
_MIXES = ("and", "or", "xor")
_STEPS = ("add", "sub", "inc", "dec", "neg")
_STRINGS = ("movsb", "movsw", "movsd", "stosb", "stosw", "stosd")


def is_room(name: str) -> bool:
    return _MAKES_ROOM.fullmatch(name) is not None


def is_prolog(name: str) -> bool:
    """Whether a function makes the frame of who calls it, with a handler of exceptions, for `ebp` to tell of it."""
    return name == "__EH_prolog"


class Steps(Operands):
    def __init__(self, code: bytes, sites: dict[int, RelocSite], own: Locals) -> None:
        super().__init__(sites, own)
        self._code = code
        self._takes: Callable[[list[int]], int] | None = min  # which of several sizes a function is taken for
        self._unsure: set[int] = set()  # the calls of functions whose names leave that open

    def _result(self, one: capstone.CsInsn, state: State) -> Value | None:
        """What the first operand holds behind an instruction, if that is known."""
        name, ops = one.mnemonic, one.operands
        if name == "lea":
            return self.address(one, ops[1], state)
        if name == "mov":
            return self._read(one, ops[1], state) if ops[0].size == 4 else None
        if name in ("movsx", "movzx") and ops[0].size == 4:
            found = self._narrow(one, ops[1], state)
            return found if found and (name == "movsx" or self._ends_of(found, state)[0] >= 0) else None
        if name == "xor":
            is_same = ops[0].type == ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg
            return Value() if is_same and ops[0].size == 4 else None
        if name == "imul" and len(ops) >= 2:
            one_factor, other = (self._read(one, op, state) for op in ops[-2:])
            if one_factor and other and not other.terms and not other.base:
                return one_factor.times(other.const)
            return None
        if name not in ("add", "sub", "inc", "dec", "shl", "neg", "not"):
            return None
        first = self._read(one, ops[0], state)
        if first is None or name in ("neg", "not"):
            turned = first and first.times(-1)
            return turned.plus(Value(-1)) if turned and name == "not" else turned
        if name in ("inc", "dec"):
            return first.plus(Value(1 if name == "inc" else -1))
        second = self._read(one, ops[1], state)
        if second is None:
            return None
        if name == "shl":
            return first.times(1 << (second.const & 31)) if not (second.terms or second.base) else None
        return first.plus(second) if name == "add" else first.minus(second)

    def _step(self, one: capstone.CsInsn, state: State) -> None:
        name, ops = one.mnemonic, one.operands
        if name[0] == "j" or name == "nop":
            return
        state.take(one)
        if name == "lea" and one.address in self._names:
            state.shared |= {self._names[one.address]}
        if name == "call":
            self._call(one, state)
        elif name == "leave":
            frame = state.held["ebp"]
            state.held["esp"] = frame.plus(Value(4))
            state.held["ebp"] = is_stack(frame) and state.held.get(frame.const) or self._new(one, "ebp", state)
        elif name in ("push", "pop"):
            self._stack(one, state)
        elif name in ("cmp", "test"):
            read = self._read if ops[0].size == 4 else self._narrow
            first, second = (read(one, op, state) for op in ops)
            if ops[0].size < 4:
                self.split |= wholes_of(first) | wholes_of(second)
            if name == "test":
                second = Value() if first and first == second else None
            state.tested = test_of(first, second)
        else:
            self._assign(one, state)
        state.settle(is_framed=self.is_framed(state))

    def _assign(self, one: capstone.CsInsn, state: State) -> None:
        ops, (_, written) = one.operands, one.regs_access()
        name, is_lost = self._names.get(one.address, ""), self._is_lost(one, state)
        chosen, bits, low = self._chosen(one, state), self._left(one, state), self._low(one, state)  # until now
        is_empty = low is not None and bool(ops) and ops[0].type == X86_OP_REG and self._was_empty(one, state)
        whole_one = low[1] if low and (not ops or is_empty and self._ends_of(low[1], state)[0] >= 0) else None
        divided = self._divided(one, state)
        is_up = one.mnemonic == "cdq" and self._ends_of(state.held["eax"], state)[0] >= 0
        self._overwrite(one, state)
        result, lookup = self._result(one, state) if ops else None, self._lookup(one, state)
        place = self.place(one, ops[0], state) if ops and one.operands[0].access & capstone.CS_AC_WRITE else None
        names = {one.reg_name(register) for register in written} - ({"eax"} if one.mnemonic == "cdq" else set())
        size = self.width(one, ops[0], state) if one.mnemonic.split()[-1] in _STRINGS else None
        for register in {whole(name) for name in names} & {*REGISTERS} - {place}:
            passed = state.held[register].plus(Value(size)) if size and register in ("esi", "edi") else None
            if register == "eax" and one.mnemonic in ("cwde", "cbw") or low and ops:
                passed = whole_one if one.mnemonic != "cbw" else None
            passed = Value() if is_up and register == "edx" else passed
            state.held[register] = passed or self._new(one, register, state)
            if passed is None:
                made = state.held[register].terms[0][0]
                is_part = one.mnemonic[:3] == "set" or one.mnemonic in ("mov", "cwde", *_MIXES)  # of the register
                self._note(made, lookup, None, divided.get(register, bits if is_part else None), low)
                self.forgotten |= {made} if is_lost else set()
                if one.mnemonic == "cdq" and register == "edx":
                    self._masks.add(made)
                    self._signs[made] = state.held["eax"]
        if place is not None:
            state.put(place, result or self._new(one, place, state), is_private=self.is_private(one), name=name)
            if result is None:
                made = state.held[place].terms[0][0]
                is_same = ops[0].type == ops[-1].type == X86_OP_REG and ops[0].reg == ops[-1].reg
                is_sign = one.mnemonic == "sar" and ops[0].size == 4 and ops[1].type == X86_OP_IMM
                if one.mnemonic == "sbb" and is_same or is_sign and ops[1].imm & 31 == 31:
                    self._masks.add(made)
                self._note(made, lookup, chosen, bits)
                self.forgotten |= {made} if is_lost else set()
        elif low and ops and (at := self._part_of_stack(one, state)) is not None:
            slot = at - at % 4
            state.put(slot, self._new(one, slot, state), is_private=self.is_private(one), name=name)
            made = state.held[slot].terms[0][0]
            self._note(made, None, None, None, low, at % 4)
            self.split.add(made)
        is_sure = "eflags" in names and one.mnemonic != "imul"
        if one.mnemonic in _SHIFTS:  # by nothing leaves the flags as they were
            is_sure = ops[-1].type == X86_OP_IMM and bool(ops[-1].imm & 31)
            if ops[-1].type == X86_OP_IMM and not is_sure:
                return
        is_followed = place is not None and (result is not None or one.mnemonic in (*_MIXES, "sar", "shr"))
        if "eflags" in names or not keeps_flags(one.mnemonic):
            state.tested = Test(state.held[place], 0, "result") if is_sure and is_followed else None

    def _overwrite(self, one: capstone.CsInsn, state: State) -> None:
        """Forgets all that a write to memory may change, but the place that `_assign` tells of."""
        if one.mnemonic.split()[-1] in _STRINGS:
            row, size = state.held["edi"], self.width(one, one.operands[0], state)
            state.overwrite(row, ENDLESS if size is None else size, is_frames=is_frame(row), is_told=False)
            return
        for number, op in writes(one):
            is_frames, is_told = self.is_frames(one, op, state), number == 0 and bool(op.access & capstone.CS_AC_WRITE)
            name = self._names.get(one.address, "")
            state.overwrite(self.address(one, op, state), op.size, is_frames=is_frames, is_told=is_told, name=name)

    def _lookup(self, one: capstone.CsInsn, state: State) -> tuple[int, Value] | None:
        """(where a table of bytes in the code is, the index) if one is read into an empty register."""
        if one.mnemonic not in ("mov", "movzx") or one.operands[1].type != X86_OP_MEM or one.operands[1].size != 1:
            return None
        site = self._site.get(one.address + one.disp_offset) if one.disp_offset else None
        if site is None or site.target_kind != "self":
            return None
        register = WHOLE.get(one.reg_name(one.operands[0].reg))
        if one.mnemonic == "mov" and state.held.get(register) != Value():
            return None
        found = self.address(one, one.operands[1], state)
        return (site.addend, Value(0, found.terms).plus(Value(found.const - site.addend))) if found else None

    def _chosen(self, one: capstone.CsInsn, state: State) -> Value | None:
        """What an `and` with a mask leaves as it is or makes 0. This is how `a ? b : 0` is done without a jump."""
        if one.mnemonic != "and" or one.operands[0].size != 4:
            return None
        first, second = (self._read(one, op, state) for op in one.operands)
        for mask, other in ((first, second), (second, first)):
            if mask and other and len(mask.terms) == 1 and mask == unknown(mask.terms[0][0]):
                if mask.terms[0][0] in self._masks:
                    return other
        return None

    def _left(self, one: capstone.CsInsn, state: State) -> Range | None:
        """The least and the most that an instruction makes, if that has fewer bits than a register. None if it may have
        all."""
        name, ops = one.mnemonic, one.operands
        if name == "cwde":
            return signed_range(2)
        is_told = bool(ops) and ops[0].size == 4 and ops[-1].type == X86_OP_IMM and self.is_number(one, ops[-1])
        if name in _MIXES:
            return self._mixed(one, state)
        if name in ("movzx", "movsx"):
            return Range(0, (1 << 8 * ops[1].size) - 1) if name == "movzx" else signed_range(ops[1].size)
        if name in ("adc", "sbb", "imul") and len(ops) == 2 and ops[0].size == 4:
            both = [self._read(one, op, state) for op in ops]
            ends, is_same = [self._ends_of(value, state) for value in both], both[0] is not None and both[0] == both[1]
            return multiplied(*ends, is_same=is_same) if name == "imul" else carried(name, *ends)
        if name in ("shl", "shr", "sar") and ops[0].size == 4 and ops[-1].type == X86_OP_REG:
            moved, by = self._read(one, ops[0], state), self._narrow(one, ops[1], state)
            return shifted(name, self._ends_of(moved, state), self._ends_of(by, state))
        if name in ("shr", "sar") and is_told and (by := ops[1].imm & 31):
            least, most = self._ends_of(self._read(one, ops[0], state), state)
            if name == "shr" and least < 0:
                return Range(0, (1 << 32 - by) - 1)
            whole_ends = signed_range(4)
            if by <= _FEWEST:  # an end that is only a register's own tells nothing
                least, most = (None if one == end else one for one, end in zip((least, most), whole_ends))
            return Range(*(None if one is None else one >> by for one in (least, most)))
        if (name[:3] == "set" or name == "mov" and ops[0].size < 4) and ops[0].type == X86_OP_REG:
            # MSVC 6 loads a byte like that, into a register that it has cleared.
            is_all = self._was_empty(one, state)
            return Range(0, 1 if name[:3] == "set" else (1 << 8 * ops[0].size) - 1) if is_all else None
        return None

    def _mixed(self, one: capstone.CsInsn, state: State) -> Range | None:
        """The same of a mask or the like. One over the low bytes of a register leaves the others as they are."""
        name, (first, second) = one.mnemonic, one.operands
        if first.size == 4:
            return mixed(name, *(self._ends_of(self._read(one, op, state), state) for op in (first, second)))
        if first.type != X86_OP_REG or (part := one.reg_name(first.reg)) not in WHOLE or part[-1] == "h":
            return None
        above = -(1 << 8 * first.size) if name == "and" else 0  # what stands there for the bytes that are left alone
        ends = above, above + (1 << 8 * first.size) - 1
        if second.type == X86_OP_IMM:
            ends = (above + second.imm % (1 << 8 * first.size),) * 2
        return mixed(name, self._ends_of(state.held[WHOLE[part]], state), ends)

    def _divided(self, one: capstone.CsInsn, state: State) -> dict[str, Range]:
        """{register: the ends of what a division by a number above 0 leaves there, or a product of 64 bits}. The rest
        has the sign of what is divided."""
        name, ops = one.mnemonic, one.operands
        if name not in ("div", "idiv", "mul", "imul") or len(ops) != 1 or ops[0].size != 4:
            return {}
        by, high, low = self._read(one, ops[0], state), state.held["edx"], state.held["eax"]
        (least, most), whole_ends = self._ends_of(low, state), signed_range(4)
        if name in ("mul", "imul"):
            return halves(name, (least, most), self._ends_of(by, state))
        fewest, by_most = self._ends_of(by, state)
        if fewest <= 0:
            return {}
        is_plain = least >= 0 and high == Value()  # with nothing in its upper half
        if name == "div":
            quotient = {"eax": Range(least // by_most, most // fewest)} if is_plain else {}
            return {"edx": Range(0, by_most - 1), **quotient}
        if not is_plain and (len(high.terms) != 1 or self._signs.get(high.terms[0][0]) != low):
            least, most = whole_ends[:2]
        found = {"edx": Range(-min(by_most - 1, max(-least, 0)), min(by_most - 1, max(most, 0)))}
        if (least, most) != whole_ends[:2]:
            signs = [(abs(end), 1 if end >= 0 else -1) for end in (least, most)]
            quotients = [size // each * sign for size, sign in signs for each in (fewest, by_most)]
            found["eax"] = Range(min(quotients), max(quotients))
        return found

    @staticmethod
    def _was_empty(one: capstone.CsInsn, state: State) -> bool:
        """Whether a register of which an instruction only writes the low bytes held nothing else."""
        part = one.reg_name(one.operands[0].reg)
        return state.held.get(WHOLE.get(part)) == Value() and part[-1] != "h"

    def _low(self, one: capstone.CsInsn, state: State) -> tuple[int, Value] | None:
        """(how many low bytes an instruction writes, what they are) if it is known to leave all others alone, or makes
        them of the sign."""
        name, ops = one.mnemonic, one.operands
        if name in ("cwde", "cbw"):
            found = self.low(state.held["eax"], 2 if name == "cwde" else 1, state)
            return (2, found) if found else None
        if not ops or ops[0].size not in (1, 2) or name[:3] == "set" or name.split()[-1] in _STRINGS:
            return None
        is_high = ops[0].type == X86_OP_REG and one.reg_name(ops[0].reg)[-1] == "h"
        if is_high or not ops[0].access & capstone.CS_AC_WRITE:
            return None
        size, ends = ops[0].size, signed_range(ops[0].size)
        if name == "mov":
            found = self._narrow(one, ops[1], state)
        elif name in (*_STEPS, *_MIXES, "sar"):
            some = [self._narrow(one, op, state) for op in ops]
            found = self.low(self._stepped(name, *some), size, state)
            limits = [self._ends_of(value, state) if value else ends[:2] for value in some]
            if name in _MIXES:
                ends = mixed(name, *limits) or ends
            elif name == "sar" and ops[-1].type == X86_OP_IMM:
                ends = Range(*(end >> (ops[-1].imm & 31) for end in limits[0]))
        else:
            found = None
        if found is None:
            made = "made", one.address, "low"
            state.forget(made)
            self._note(made, None, None, ends)
            found = unknown(made)
        return size, found

    @staticmethod
    def _stepped(name: str, first: Value | None, other: Value | None = None) -> Value | None:
        """What an instruction makes of numbers of one or two bytes, before what is too long for them is cut off."""
        if first is None or name in ("add", "sub") and other is None:
            return None
        if name in ("add", "sub"):
            return first.plus(other) if name == "add" else first.minus(other)
        if name in ("inc", "dec"):
            return first.plus(Value(1 if name == "inc" else -1))
        return first.times(-1) if name == "neg" else Value() if name == "xor" and first == other else None

    def _part_of_stack(self, one: capstone.CsInsn, state: State) -> int | None:
        """Where on the stack an instruction writes one or two bytes, all in one place."""
        at = self.address(one, one.operands[0], state) if one.operands[0].type == X86_OP_MEM else None
        return at.const if at is not None and is_stack(at) and at.const % 4 + one.operands[0].size <= 4 else None

    def _stack(self, one: capstone.CsInsn, state: State) -> None:
        is_push, op = one.mnemonic == "push", one.operands[0]
        value = self._read(one, op, state) if is_push else None
        top = state.held["esp"]
        moved = top.plus(Value(-4 if is_push else 4))
        slot = (moved if is_push else top).const if is_stack(top) else None
        if is_push:
            is_saved = value is not None and self._is_saved(one, value, state)
            if slot is not None:
                state.put(slot, value or self._new(one, slot, state))
                state.pushed |= set() if is_saved else {slot}
            else:  # it may be a place that is held by another address
                state.drop(stack=False)
        else:
            place = self.place(one, op, state) if op.type == X86_OP_REG else None
            if place is None:  # one in memory
                state.private = frozenset()
                state.drop(stack=True)
            if place is not None:
                state.held[place] = state.held.get(slot) or self._new(one, place, state)
        state.held["esp"] = moved

    @staticmethod
    def _is_saved(one: capstone.CsInsn, value: Value, state: State) -> bool:
        """Whether a register is put on the stack that a function has to give back, and that still holds what
        the caller had there. Only the first time: all others are arguments."""
        register = one.reg_name(one.operands[0].reg) if one.operands[0].type == X86_OP_REG else ""
        is_own = len(value.terms) == 1 and value == unknown(("in", value.terms[0][0][1], register))
        is_kept = any(own == value for place, own in state.held.items() if isinstance(place, int))
        return register in _SAVED and is_own and not is_kept

    def _taken_off(self, call: capstone.CsInsn, depth: int) -> int | None:
        """What a function takes off the stack whose name does not tell. Only the ways behind it may."""
        return None

    def _call(self, one: capstone.CsInsn, state: State) -> None:
        """All but a `__cdecl` function takes its arguments off the stack. It may change them,
        all that is not on the stack, and what is on it if anybody was given an address there."""
        name, top, size = self.callee(one), state.held["esp"], state.held["eax"]
        pushed, sizes = state.bytes_pushed(), stack_bytes(name)
        if len(sizes) > 1 and is_stack(top):  # nothing tells but that they were not on the stack ahead of all
            sizes = [each for each in sizes if each <= -top.const]
        given = sizes[0] if len(sizes) == 1 else None
        if len(sizes) > 1:
            self._unsure.add(one.address)
            given = self._takes(sizes) if self._takes else None
        elif not sizes and is_stack(top) and convention(name) != CDECL and not is_room(name):
            given = self._taken_off(one, -top.const)
        state.drop(stack=state.is_taken)
        if is_stack(top):
            state.drop_below(top.const + (pushed if given is None else given))
            for place in state.moved() if given is None else ():
                del state.held[place]
        for lost in _LOST_IN_CALLS:
            state.held[lost] = self._new(one, lost, state)
        room, taken = _MAKES_ROOM.fullmatch(name), 0 if convention(name) == CDECL else given
        if room:
            is_told = not (room[1] or size.terms or size.base) and size.const > 0
            taken = -size.const if is_told else None
        # Nobody knows where the stack ends behind a function that has no name, or one that does not tell.
        state.held["esp"] = self._new(one, "esp", state) if taken is None else top.plus(Value(taken))
        state.tested = None
        if is_prolog(name) and is_stack(top):  # `ebp` is where the call's return address was, and is kept there
            state.put(top.const - 4, state.held["ebp"])
            state.held["ebp"], state.held["esp"] = top.plus(Value(-4)), top.plus(Value(-16))
