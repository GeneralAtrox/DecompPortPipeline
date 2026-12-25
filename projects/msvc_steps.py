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
from projects.msvc_parts import UNTOLD
from projects.msvc_names import CDECL, convention, stack_bytes
from projects.msvc_few import MIXES, STEPS, STRINGS, Few
from projects.msvc_looks import mask_look
from projects.msvc_state import ENDLESS, REGISTERS, WHOLE, State, is_frame, is_stack, whole, writes
from projects.msvc_values import Range, Value, unknown

_LOST_IN_CALLS = ("eax", "ecx", "edx")
# What makes room on the stack for as many bytes as `eax` says. Those with a number align its end as well.
_MAKES_ROOM = re.compile(r"_*(?:chkstk|alloca_probe)(_\w+)?")
_SHIFTS = ("shl", "shr", "sar", "shld", "shrd")
_FEW = 128  # numbers from the least to the most, which is fewer than those of a `char`
_SAVED = ("ebx", "esi", "edi", "ebp")  # what a function has to give back as it was


def is_room(name: str) -> bool:
    return _MAKES_ROOM.fullmatch(name) is not None


def is_prolog(name: str) -> bool:
    """Whether a function makes the frame of who calls it, with a handler of exceptions, for `ebp` to tell of it."""
    return name == "__EH_prolog"


class Steps(Few):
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
        if name == "or":
            return self._bits_set(one, self._read(one, ops[0], state), state) if ops[0].size == 4 else None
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
            state.tested = self._compared(one, state)
        else:
            self._assign(one, state)
        state.settle(is_framed=self.is_framed(state))

    def _compared(self, one: capstone.CsInsn, state: State) -> Test | None:
        """What `cmp` or `test` asks."""
        ops, size = one.operands, one.operands[0].size
        read = self._read if size == 4 else self._narrow
        first, second = (read(one, op, state) for op in ops)
        if one.mnemonic == "cmp":
            return test_of(first, second) or self._compared_with(first, second, state)
        if first and first == second:
            return test_of(first, Value())
        for op, mask in ((ops[0], second), (ops[1], first)):
            if mask and not mask.terms and not mask.base and op.type != X86_OP_IMM:
                seen = self._seen(one, op, mask_look(mask.const, size), state)
                return Test(seen, 0, "result") if seen else None
        return None

    def _compared_with(self, first: Value | None, second: Value | None, state: State) -> Test | None:
        """A comparison of two numbers that nobody knows. The ends of one tell of the other, if they are nearer to each
        other than those of any `char`, of which nothing is told."""
        for value, other, is_turned in ((first, second, False), (second, first, True)):
            if value and other and not other.base:
                least, most = self._ends_of(other, state)
                if most - least < _FEW:
                    is_low = not least and not most & most + 1 and len(other.terms) == 1 and other.terms[0][1] == 1
                    asked = state.near().get(other.terms, Range()).most  # by a comparison
                    is_of_bits = is_low and not other.const and (asked is None or asked > most)
                    return Test(value, least, up_to=most, is_turned=is_turned, is_of_bits=is_of_bits)
        return None

    def _assign(self, one: capstone.CsInsn, state: State) -> None:
        ops, (_, written) = one.operands, one.regs_access()
        name, is_lost = self._names.get(one.address, ""), self._is_lost(one, state)
        chosen, bits, low = self._chosen(one, state), self._told_left(one, state), self._low(one, state)  # until now
        root, passed_on = self._some_bits(one, state), self._merged(one, low, state)
        divided = self._told_divided(one, state)
        is_up = one.mnemonic == "cdq" and self._ends_of(state.held["eax"], state)[0] >= 0
        self._overwrite(one, state)
        result, lookup = self._result(one, state) if ops else None, self._lookup(one, state)
        place = self.place(one, ops[0], state) if ops and one.operands[0].access & capstone.CS_AC_WRITE else None
        names = {one.reg_name(register) for register in written} - ({"eax"} if one.mnemonic == "cdq" else set())
        size = self.width(one, ops[0], state) if one.mnemonic.split()[-1] in STRINGS else None
        for register in {whole(name) for name in names} & {*REGISTERS} - {place}:
            passed = state.held[register].plus(Value(size)) if size and register in ("esi", "edi") else None
            is_own = low is not None and register == (whole(one.reg_name(ops[0].reg)) if ops else "eax")
            passed = passed_on.value if is_own else passed
            passed = Value() if is_up and register == "edx" else passed
            state.held[register] = passed or self._new(one, register, state)
            if passed is None:
                made = state.held[register].terms[0][0]
                is_part = one.mnemonic[:3] == "set" or one.mnemonic in ("mov", "cwde", *MIXES)  # of the register
                known = bits if is_part and bits != UNTOLD else passed_on.bits if is_own else UNTOLD
                self._note(made, lookup, None, divided.get(register, known), low if is_own else None, passed_on.at)
                self._keep(made, root, state, passed_on if is_own else None)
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
                self._keep(made, root, state)
                self.forgotten |= {made} if is_lost else set()
        elif low and ops and (at := self._part_of_stack(one, state)) is not None:
            slot = at - at % 4
            is_private = self.is_private(one)
            state.put(slot, passed_on.value or self._new(one, slot, state), is_private=is_private, name=name)
            if passed_on.value is None:
                made = state.held[slot].terms[0][0]
                self._note(made, None, None, passed_on.bits, low, at % 4)
                self._keep(made, None, state, passed_on)
        is_sure = "eflags" in names and one.mnemonic != "imul"
        if one.mnemonic in _SHIFTS:  # by nothing leaves the flags as they were
            is_sure = ops[-1].type == X86_OP_IMM and bool(ops[-1].imm & 31)
            if ops[-1].type == X86_OP_IMM and not is_sure:
                return
        is_followed = result is not None or one.mnemonic in (*MIXES, "sar", "shr") or place is None and one.mnemonic in STEPS
        if "eflags" in names or not keeps_flags(one.mnemonic):
            own = state.held[place] if place is not None else low[1] if low and ops else None
            state.tested = Test(own, 0, "result") if own and is_sure and is_followed else None

    def _overwrite(self, one: capstone.CsInsn, state: State) -> None:
        """Forgets all that a write to memory may change, but the place that `_assign` tells of."""
        if one.mnemonic.split()[-1] in STRINGS:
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
