"""What the operands of single instructions of 32-bit Visual C++ code are: where they stand, and what they hold."""
from __future__ import annotations

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from core.schema import RelocSite
from projects.msvc_locals import Locals
from projects.msvc_looks import Look, over, part_look
from projects.msvc_parts import Parts, signed
from projects.msvc_state import REGISTERS, WHOLE, Place, State, is_frame, is_stack, whole
from projects.msvc_values import Value, unknown

BEFORE = "before"  # what a place held that the same instruction then writes to


class Operands(Parts):
    """`sites` are the relocated fields in the code, by where they are, and `own` is what its instructions use on the
    stack."""

    def __init__(self, sites: dict[int, RelocSite], own: Locals) -> None:
        super().__init__()
        self._private, self._names, self._site = own.private, own.names, sites
        self._is_framed = False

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
        return None if place is None else self._get(one, place, state, is_written=bool(op.access & capstone.CS_AC_WRITE))

    def _get(self, one: capstone.CsInsn, place: Place, state: State, *, is_written: bool = False) -> Value:
        """What a place holds. `is_written`: it then holds something else behind this."""
        is_private, name = one.address in self._private, self._names.get(one.address, "")
        # What a variable without an address held there says nothing of another one that has its place now.
        if place not in state.held or place in state.private and not is_private:
            made = self._new(one, (BEFORE, place) if is_written else place, state)
            if state.is_lost(place, name):
                if place in state.lost:
                    self.shared_with.setdefault(made.terms[0][0], set()).update(state.lost[place])
                else:
                    self.forgotten.add(made.terms[0][0])
            state.put(place, made, is_private=is_private, name=name)
        return state.held[place]

    def _source(self, one: capstone.CsInsn, op: capstone.x86.X86Op, state: State) -> tuple[Value | None, int]:
        """(what an operand of one or two bytes is a part of, how many bytes stand ahead of it there). None if nothing is
        known of it."""
        if op.type == X86_OP_REG:
            name = one.reg_name(op.reg)
            return (state.held[WHOLE[name]], int(name[-1] == "h")) if name in WHOLE else (None, 0)
        at = self.address(one, op, state) if op.type == X86_OP_MEM and op.size < 4 else None
        if at is None or not is_stack(at):
            return at and self._get(one, at, state), 0
        beside = at.const % 4
        if beside + op.size > 4:  # of two places, and what it tells of either is not followed
            for place in (at.const - beside, at.const - beside + 4):
                self.split |= {symbol for symbol, _ in self._get(one, place, state).terms}
            return None, 0
        return self._get(one, at.const - beside, state), beside

    def _narrow(self, one: capstone.CsInsn, op: capstone.x86.X86Op, state: State) -> Value | None:
        """What an operand of one or two bytes is, as a number with a sign. None if nothing is known of it."""
        if op.type == X86_OP_IMM:
            return None if self.number_site(one) else Value(signed(op.imm, one.operands[0].size))
        value, at = self._source(one, op, state)
        return self.part(value, at, op.size, state)

    def _seen(self, one: capstone.CsInsn, op: capstone.x86.X86Op, look: Look, state: State) -> Value | None:
        """What a look at an operand gives, by the name that it has wherever it is asked for."""
        if op.size == 4:
            return self.looked(self._read(one, op, state), look, state.bits)
        value, at = self._source(one, op, state)
        found = over(look, part_look(at, op.size))
        return self.looked(value, found, state.bits) if found else None

    def _is_lost(self, one: capstone.CsInsn, state: State) -> bool:
        """Whether an instruction reads anything from the stack that was known there, but is not any more."""
        name = self._names.get(one.address, "")
        for op in one.operands if one.mnemonic != "lea" else ():
            if op.type == X86_OP_MEM and op.access & capstone.CS_AC_READ:
                at = self.address(one, op, state)
                if at is None or not is_frame(at):
                    continue
                first = at.const - at.const % 4 if is_stack(at) else at
                if (op.size < 4 or first not in state.held) and state.is_lost(first, name):
                    return True
        return False

    @staticmethod
    def _new(one: capstone.CsInsn, place: Place | tuple[str, Place], state: State) -> Value:
        symbol = ("made", one.address, place)
        state.forget(symbol)
        return unknown(symbol)

    def is_number(self, one: capstone.CsInsn, op: capstone.x86.X86Op) -> bool:
        """Whether an operand is a number that the instruction itself gives, and no address that the linker writes."""
        return op.type == X86_OP_IMM and one.address + one.imm_offset not in self._site

    @staticmethod
    def width(one: capstone.CsInsn, op: capstone.x86.X86Op, state: State) -> int | None:
        """How many bytes an operand in memory has, or a whole row of them. None if nobody knows."""
        if not one.mnemonic.startswith("rep"):
            return op.size
        count = state.held["ecx"]
        return None if count.terms or count.base or count.const < 0 else op.size * count.const

    @staticmethod
    def is_frames(one: capstone.CsInsn, op: capstone.x86.X86Op, state: State) -> bool:
        """Whether the address of an operand in memory was made from the stack's."""
        used = [whole(one.reg_name(each)) for each in (op.mem.base, op.mem.index) if each]
        return any(name == "esp" or name in REGISTERS and is_frame(state.held[name]) for name in used)

    def callee(self, one: capstone.CsInsn) -> str:
        """The name of the function that a call leads to, or `__imp_` and that of another file's. Empty if unknown."""
        site = self._site.get(one.address + (one.imm_offset or one.disp_offset))
        return site.target_name if site and (one.imm_offset or site.target_name.startswith("__imp_")) else ""
