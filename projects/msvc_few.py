"""What an instruction makes of how few bits its operands have, or leaves of them: a mask, a shift, a division, or a byte
that is written into a register or onto the stack beside others that stay as they were.
"""
from __future__ import annotations

from typing import NamedTuple

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from projects.msvc_looks import Look, mask_look, part_look, shift_look
from projects.msvc_operands import Operands
from projects.msvc_parts import carried, divided, halves, look_of, mixed, multiplied, shifted, signed, signed_range
from projects.msvc_state import WHOLE, State, is_stack
from projects.msvc_values import Range, Symbol, Value, unknown

# What is moved down by no more bits may still be further from any variable than a program is long, on both sides: that
# tells no more of an index than nothing does.
_FEWEST = 4
MIXES = ("and", "or", "xor")
STEPS = ("add", "sub", "inc", "dec", "neg")
STRINGS = ("movsb", "movsw", "movsd", "stosb", "stosw", "stosd")
_WORD = 1 << 32


class Written(NamedTuple):
    """What holds a byte or two that an instruction writes, with the others that it leaves alone: its `value` if that is
    known, or else its ends. `at` are the bytes ahead of those that are written, and `size` how many they are. `was` is
    the unknown that the others are still of."""

    value: Value | None = None
    bits: Range | None = None
    at: int = 0
    size: int = 0
    was: Symbol | None = None


class Few(Operands):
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
        if name in MIXES:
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
        """{register: the ends of what a division leaves there, or a product of 64 bits}"""
        name, ops, whole_ends = one.mnemonic, one.operands, signed_range(4)[:2]
        if name not in ("div", "idiv", "mul", "imul") or len(ops) != 1 or ops[0].size != 4:
            return {}
        by, high, low = self._read(one, ops[0], state), state.held["edx"], state.held["eax"]
        ends, by_ends = self._ends_of(low, state), self._ends_of(by, state)
        if name in ("mul", "imul"):
            return halves(name, ends, by_ends)
        is_plain = high == Value() and (name == "div" or ends[0] >= 0)  # with nothing in its upper half
        if is_plain or name == "idiv" and len(high.terms) == 1 and self._signs.get(high.terms[0][0]) == low:
            return divided(name, ends, by_ends)
        return {register: known for register, known in divided(name, whole_ends, by_ends).items() if register == "edx"}

    def _some_bits(self, one: capstone.CsInsn, state: State) -> Value | None:
        """What an instruction leaves some bits of, by the name of these bits. None if it is none of them alone."""
        name, ops = one.mnemonic, one.operands
        if name == "cdq":
            return self.looked(state.held["eax"], Look(1 << 31, 31, 0), state.bits)
        if len(ops) != 2:
            return None
        if name in ("shr", "sar") and ops[0].size == 4 and ops[1].type == X86_OP_IMM and (by := ops[1].imm & 31):
            return self._seen(one, ops[0], shift_look(name, by), state)
        if name == "and" and ops[0].size == 4:
            for op, other in (ops, reversed(ops)):
                mask = self._read(one, other, state)
                if mask and not mask.terms and not mask.base and op.type != X86_OP_IMM:
                    return self._seen(one, op, mask_look(mask.const, 4), state)
            return None
        is_part = ops[0].type == X86_OP_REG and one.reg_name(ops[0].reg) in WHOLE
        if name == "movzx" and ops[0].size == 4 or name == "mov" and is_part and self._was_empty(one, state):
            if ops[1].type == X86_OP_IMM:
                return None
            value, at = self._source(one, ops[1], state)
            return self.looked(value, part_look(at, ops[1].size)._replace(top=None), state.bits)
        if name == "and" and is_part and self.is_number(one, ops[1]):
            part = one.reg_name(ops[0].reg)
            field = part_look(int(part[-1] == "h"), ops[0].size)
            return self.looked(
                state.held[WHOLE[part]], mask_look(~field.mask | ops[1].imm << field.by & field.mask, 4), state.bits
            )
        return None

    def _keep(self, made: Symbol, bits: Value | None, state: State, written: Written | None = None) -> None:
        """Notes which bits of another unknown one is, and what is told of those that a write has left alone."""
        found = look_of(bits.terms[0][0]) if bits and bits.terms else None
        if found and bits == unknown(bits.terms[0][0]) and found[0] != made:
            state.bits[made] = found
        if written is None or written.was in (None, made):
            return
        field = part_look(written.at, written.size).mask
        for key, known in list(state.ranges.items()):
            seen = look_of(key[0][0]) if len(key) == 1 and key[0][1] == 1 else None
            if seen and seen[0] == written.was and seen[1][3:] == (0, 1) and not seen[1].mask & field:
                if (own := self.looked(unknown(made), seen[1])) is not None and own.terms:
                    state.ranges[own.terms] = known

    def _merged(self, one: capstone.CsInsn, low: tuple[int, Value] | None, state: State) -> Written:
        """What a register or a place on the stack holds once `low` was written into it."""
        ops = one.operands
        if low is None:
            return Written()
        if not ops:
            return Written(low[1] if one.mnemonic == "cwde" else None, None, 0, low[0])
        if ops[0].type == X86_OP_REG:
            part = one.reg_name(ops[0].reg)
            was, at = state.held.get(WHOLE.get(part)), int(part[-1] == "h")
        elif (place := self._part_of_stack(one, state)) is not None:
            slot, at = place - place % 4, place % 4
            is_other = slot in state.private and not self.is_private(one)
            was = None if is_other else state.held.get(slot)
        else:
            return Written()
        size, (least, most) = low[0], self._ends_of(low[1], state)
        field, end = part_look(at, size).mask, 256 ** (at + size)
        if was is None or was.base:
            return Written(None, None, at, size)
        if not was.terms:
            rest = signed(was.const & ~field, 4)
            if not low[1].terms and not low[1].base:
                return Written(Value(signed(rest & ~field | low[1].const << 8 * at & field, 4)), None, at, size)
            if least >= 0 or end == _WORD:
                return Written(low[1].times(256**at).plus(Value(rest)), None, at, size)
            return Written(None, Range(rest, rest + field), at, size)
        first, last = self._ends_of(was, state)
        bits = Range(first // end * end, last // end * end + end - 1) if end < _WORD else None
        whole_ends = signed_range(4)
        if bits:
            bits = Range(None if first == whole_ends.least else bits.least, None if last == whole_ends.most else bits.most)
        symbol = was.terms[0][0]
        return Written(None, bits, at, size, symbol if was == unknown(symbol) else None)

    @staticmethod
    def _was_empty(one: capstone.CsInsn, state: State) -> bool:
        """Whether a register of which an instruction only writes the low bytes held nothing else."""
        part = one.reg_name(one.operands[0].reg)
        return state.held.get(WHOLE.get(part)) == Value() and part[-1] != "h"

    def _low(self, one: capstone.CsInsn, state: State) -> tuple[int, Value] | None:
        """(how many bytes an instruction writes, what they are, as a number with a sign) if it is known to leave all
        others alone, or makes them of the sign."""
        name, ops = one.mnemonic, one.operands
        if name in ("cwde", "cbw"):
            found = self.low(state.held["eax"], 2 if name == "cwde" else 1, state)
            return (2, found) if found else None
        if not ops or ops[0].size not in (1, 2) or name.split()[-1] in STRINGS or not ops[0].access & capstone.CS_AC_WRITE:
            return None
        size, ends = ops[0].size, signed_range(ops[0].size)
        found = seen = None
        if name == "mov":
            found = self._narrow(one, ops[1], state)
        elif name in (*STEPS, *MIXES, "sar"):
            some = [self._narrow(one, op, state) for op in ops]
            found = self.low(self._stepped(name, *some), size, state)
            limits = [self._ends_of(value, state) if value else ends[:2] for value in some]
            if name in MIXES:
                ends = mixed(name, *limits) or ends
                if name == "and" and some[1] and not some[1].terms:
                    seen = self._seen(one, ops[0], mask_look(some[1].const, size), state)
            elif name == "sar" and ops[-1].type == X86_OP_IMM:
                ends = Range(*(end >> (ops[-1].imm & 31) for end in limits[0]))
        elif name[:3] == "set":
            ends = Range(0, 1)
        if found is None:
            made = "made", one.address, "low"
            state.forget(made)
            self._keep(made, seen, state)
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
