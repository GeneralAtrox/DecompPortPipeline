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
from projects.msvc_names import CDECL, convention, stack_bytes
from projects.msvc_state import REGISTERS, WHOLE, Place, State, is_frame, is_stack, whole, writes
from projects.msvc_values import Symbol, Value, unknown

_LOST_IN_CALLS = ("eax", "ecx", "edx")
# What makes room on the stack for as many bytes as `eax` says. Those with a number align its end as well.
_MAKES_ROOM = re.compile(r"_*(?:chkstk|alloca_probe)(_\w+)?")
_SHIFTS = ("shl", "shr", "sar", "shld", "shrd")
_SAVED = ("ebx", "esi", "edi", "ebp")  # what a function has to give back as it was
BEFORE = "before"  # what a place held that the same instruction then writes to
_STRINGS = ("movsb", "movsw", "movsd", "stosb", "stosw", "stosd")


def is_room(name: str) -> bool:
    return _MAKES_ROOM.fullmatch(name) is not None


class Steps:
    """`sites` are the relocated fields in the `code`, by where they are. `private` are the instructions that use
    a variable on the stack whose address nobody has."""

    def __init__(self, code: bytes, sites: dict[int, RelocSite], private: frozenset[int]) -> None:
        self._private, self._code, self._site = private, code, sites
        self._lookups: dict[Symbol, tuple[int, Value]] = {}  # {what a table of bytes gave: (it, the index)}
        self._masks: set[Symbol] = set()  # what is 0 or -1, as a comparison tells without a jump
        self.chosen: dict[Symbol, Value] = {}  # {what is 0 or a value, by such a mask: that value}
        self.small: dict[Symbol, int] = {}  # {what has no more bits than a mask or a part of a register: its most}
        self._wide: set[Symbol] = set()  # what had more bits than that whenever its instruction was gone through
        self._takes: Callable[[list[int]], int] | None = min  # which of several sizes a function is taken for
        self._unsure: set[int] = set()  # the calls of functions whose names leave that open
        self._is_framed = False

    def _forget_all(self) -> None:
        """Before the function is gone through anew: what was told of a value then does not hold for it now."""
        for known in (self._lookups, self._masks, self.chosen, self.small, self._wide):
            known.clear()

    def is_framed(self, state: State) -> bool:
        """Whether a register tells where the variables on the stack are, wherever that ends."""
        frame = state.held["ebp"]
        return self._is_framed and is_stack(frame) and frame.const == -4

    def is_private(self, one: capstone.CsInsn) -> bool:
        """Whether an instruction uses a variable on the stack that nobody has the address of."""
        return one.address in self._private

    def address(self, one: capstone.CsInsn, op: capstone.x86.X86Op, state: State) -> Value | None:
        """What an operand in memory has as its address."""
        if op.mem.segment:
            return None
        site = self._site.get(one.address + one.disp_offset) if one.disp_offset else None
        found: Value | None = Value(site.addend, (), site.target_name) if site else Value(op.mem.disp)
        for register, scale in ((op.mem.base, 1), (op.mem.index, op.mem.scale)):
            if register and found:
                part = state.held.get(one.reg_name(register))
                scaled = part and part.times(scale)
                found = found.plus(scaled) if scaled else None
        return found

    def place(self, one: capstone.CsInsn, op: capstone.x86.X86Op, state: State) -> Place | None:
        """The register or the place in memory that a whole operand is, if that is known."""
        if op.type == X86_OP_REG:
            name = one.reg_name(op.reg)
            return name if name in REGISTERS else None
        if op.type != X86_OP_MEM or op.size != 4:
            return None
        found = self.address(one, op, state)
        return found.const if found and is_stack(found) else found

    def number_site(self, one: capstone.CsInsn) -> RelocSite | None:
        """The field by which an instruction has an address as its number."""
        return self._site.get(one.address + one.imm_offset) if one.imm_offset else None

    def named_number(self, one: capstone.CsInsn) -> Value | None:
        """The address of a variable that an instruction has as its number."""
        site = self.number_site(one)
        return Value(site.addend, (), site.target_name) if site else None

    def _read(self, one: capstone.CsInsn, op: capstone.x86.X86Op, state: State) -> Value | None:
        if op.type == X86_OP_IMM:
            return self.named_number(one) or Value().plus(Value(op.imm))
        place = self.place(one, op, state)
        if place is None:
            return None
        is_private = one.address in self._private
        # What a variable without an address held there says nothing of another one that has its place now.
        if place not in state.held or place in state.private and not is_private:
            is_written = bool(op.access & capstone.CS_AC_WRITE)  # it then holds something else behind this
            made = self._new(one, (BEFORE, place) if is_written else place, state)
            state.put(place, made, is_private=is_private)
        return state.held[place]

    @staticmethod
    def _new(one: capstone.CsInsn, place: Place | tuple[str, Place], state: State) -> Value:
        symbol = ("made", one.address, place)
        state.forget(symbol)
        return unknown(symbol)

    def _result(self, one: capstone.CsInsn, state: State) -> Value | None:
        """What the first operand holds behind an instruction, if that is known."""
        name, ops = one.mnemonic, one.operands
        if name == "lea":
            return self.address(one, ops[1], state)
        if name == "mov":
            return self._read(one, ops[1], state) if ops[0].size == 4 else None
        if name == "xor":
            is_same = ops[0].type == ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg
            return Value() if is_same and ops[0].size == 4 else None
        if name == "imul" and len(ops) >= 2:
            one_factor, other = (self._read(one, op, state) for op in ops[-2:])
            if one_factor and other and not other.terms and not other.base:
                return one_factor.times(other.const)
            return None
        if name not in ("add", "sub", "inc", "dec", "shl", "neg"):
            return None
        first = self._read(one, ops[0], state)
        if first is None or name == "neg":
            return first and first.times(-1)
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
        if name == "call":
            self._call(one, state)
        elif name == "leave":
            frame = state.held["ebp"]
            state.held["esp"] = frame.plus(Value(4))
            state.held["ebp"] = is_stack(frame) and state.held.get(frame.const) or self._new(one, "ebp", state)
        elif name in ("push", "pop"):
            self._stack(one, state)
        elif name in ("cmp", "test"):
            first, second = (self._read(one, op, state) for op in ops)
            if name == "test":
                second = Value() if first and first == second else None
            state.tested = test_of(first, second)
        else:
            self._assign(one, state)
        state.settle(is_framed=self.is_framed(state))

    def _assign(self, one: capstone.CsInsn, state: State) -> None:
        ops, (_, written) = one.operands, one.regs_access()
        chosen, most = self._chosen(one, state), self._most_bits(one, state)  # of what memory holds until now
        self._overwrite(one, state)
        result, lookup = self._result(one, state) if ops else None, self._lookup(one, state)
        place = self.place(one, ops[0], state) if ops and one.operands[0].access & capstone.CS_AC_WRITE else None
        names = {one.reg_name(register) for register in written}
        size = self.width(one, ops[0], state) if one.mnemonic.split()[-1] in _STRINGS else None
        for register in {whole(name) for name in names} & {*REGISTERS} - {place}:
            passed = state.held[register].plus(Value(size)) if size and register in ("esi", "edi") else None
            state.held[register] = passed or self._new(one, register, state)
            if passed is None:
                is_part = one.mnemonic[:3] == "set" or one.mnemonic == "mov"  # of the register
                self._note(state.held[register].terms[0][0], lookup, None, most if is_part else None)
                if one.mnemonic == "cdq":
                    self._masks.add(state.held[register].terms[0][0])
        if place is not None:
            state.put(place, result or self._new(one, place, state), is_private=one.address in self._private)
            if result is None:
                made = state.held[place].terms[0][0]
                is_same = ops[0].type == ops[-1].type == X86_OP_REG and ops[0].reg == ops[-1].reg
                is_sign = one.mnemonic == "sar" and ops[0].size == 4 and ops[1].type == X86_OP_IMM
                if one.mnemonic == "sbb" and is_same or is_sign and ops[1].imm & 31 == 31:
                    self._masks.add(made)
                self._note(made, lookup, chosen, most)
        is_sure = "eflags" in names and one.mnemonic != "imul"
        if one.mnemonic in _SHIFTS:  # by nothing leaves the flags as they were
            is_sure = ops[-1].type == X86_OP_IMM and bool(ops[-1].imm & 31)
            if ops[-1].type == X86_OP_IMM and not is_sure:
                return
        if "eflags" in names or not keeps_flags(one.mnemonic):
            state.tested = Test(state.held[place], 0, "result") if is_sure and place is not None and result else None

    @staticmethod
    def width(one: capstone.CsInsn, op: capstone.x86.X86Op, state: State) -> int | None:
        """How many bytes an operand in memory has, or a whole row of them. None if nobody knows."""
        if not one.mnemonic.startswith("rep"):
            return op.size
        count = state.held["ecx"]
        return None if count.terms or count.base or count.const < 0 else op.size * count.const

    def _overwrite(self, one: capstone.CsInsn, state: State) -> None:
        """Forgets all that a write to memory may change, but the place that `_assign` tells of."""
        if one.mnemonic.split()[-1] in _STRINGS:
            row = state.held["edi"]
            state.overwrite(row, 1 << 31, is_frames=is_frame(row), is_told=False)
            return
        for number, op in writes(one):
            is_frames, is_told = self.is_frames(one, op, state), number == 0 and bool(op.access & capstone.CS_AC_WRITE)
            state.overwrite(self.address(one, op, state), op.size, is_frames=is_frames, is_told=is_told)

    @staticmethod
    def is_frames(one: capstone.CsInsn, op: capstone.x86.X86Op, state: State) -> bool:
        """Whether the address of an operand in memory was made from the stack's."""
        used = [whole(one.reg_name(each)) for each in (op.mem.base, op.mem.index) if each]
        return any(name == "esp" or name in REGISTERS and is_frame(state.held[name]) for name in used)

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

    def is_number(self, one: capstone.CsInsn, op: capstone.x86.X86Op) -> bool:
        """Whether an operand is a number that the instruction itself gives, and no address that the linker writes."""
        return op.type == X86_OP_IMM and one.address + one.imm_offset not in self._site

    def _most_bits(self, one: capstone.CsInsn, state: State) -> int | None:
        """The most that an instruction makes, if that has fewer bits than a register. None if it may have all."""
        name, ops = one.mnemonic, one.operands
        if name == "and" and self.is_number(one, ops[1]) and ops[0].size == 4:
            return ops[1].imm if ops[1].imm >= 0 else None
        if name == "movzx":
            return (1 << 8 * ops[1].size) - 1
        if name == "shr" and ops[1].type == X86_OP_IMM and ops[0].size == 4 and ops[1].imm & 31:
            return (1 << 32 - (ops[1].imm & 31)) - 1
        if (name[:3] == "set" or name == "mov" and ops[0].size < 4) and ops[0].type == X86_OP_REG:
            part = one.reg_name(ops[0].reg)  # MSVC 6 loads a byte like that, into a register that it has cleared
            is_empty = state.held.get(WHOLE.get(part)) == Value() and part[-1] != "h"
            return (1 if name[:3] == "set" else (1 << 8 * ops[0].size) - 1) if is_empty else None
        return None

    def _note(self, made: Symbol, lookup: tuple[int, Value] | None, chosen: Value | None, most: int | None) -> None:
        """Keeps what is told of a value that an instruction makes. The same one is gone through again once more
        ways lead to it: what it no longer tells is not known of it, and its most is that of all times."""
        for known, own in (self._lookups, lookup), (self.chosen, chosen):
            known.pop(made, None)
            if own is not None:
                known[made] = own
        if most is None:
            self._wide.add(made)
            self.small.pop(made, None)
        elif made not in self._wide:
            self.small[made] = max(most, self.small.get(made, 0))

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

    def callee(self, one: capstone.CsInsn) -> str:
        """The name of the function that a call leads to, or `__imp_` and that of another file's. Empty if unknown."""
        site = self._site.get(one.address + (one.imm_offset or one.disp_offset))
        return site.target_name if site and (one.imm_offset or site.target_name.startswith("__imp_")) else ""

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
