"""What the registers and the stack of a 32-bit Visual C++ function hold at each instruction, and in which
loops they change.

Every value is followed through the branches from the first instruction on. Where two ways meet with
different values stands a new unknown, a "meet". Comparisons and the cases of a `switch` tell the range of
an unknown. What loops do to a value is told by `msvc_loops`.
"""
from __future__ import annotations

import heapq
import re
from collections import defaultdict
from collections.abc import Collection, Iterator, Sequence

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from arch.base import DecoderPool
from core.schema import RelocSite
from projects.msvc_jumps import OTHERWISE, Test, keeps_flags, test_of, told
from projects.msvc_names import CDECL, convention
from projects.msvc_state import REGISTERS, WHOLE, Place, State, is_frame, is_stack, whole, writes
from projects.msvc_values import Symbol, Value, either, least_of, most_of, narrowed, unknown

_DECODERS = DecoderPool(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
_LOST_IN_CALLS = ("eax", "ecx", "edx")
# What throws, or is the C++ library's report of an index that is out of range, which does.
_NEVER_RETURN = re.compile(r"__CxxThrowException@8|\?_Xran@.+@std@@[A-Z]+")
# What makes room on the stack for as many bytes as `eax` says. Those with a number align its end as well.
_MAKES_ROOM = re.compile(r"_*(?:chkstk|alloca_probe)(_\w+)?")
MEET = "meet"
_MOST_VISITS = 60
_OUTSIDE = -1  # the block ahead of the first
_STRINGS = ("movsb", "movsw", "movsd", "stosb", "stosw", "stosd")


class Flow:
    """`sites` are all of the relocated fields in the `code`, whose bytes there may be anything. `private` are
    the instructions that use a variable on the stack whose address nobody has."""

    def __init__(self, code: bytes, sites: Sequence[RelocSite], private: Collection[int] = ()) -> None:
        self._private = frozenset(private)
        self._code, self._site = code, {site.offset: site for site in sites}
        self._all = list(_DECODERS.get(detail=True).disasm(code, 0))
        self._at = {one.address: index for index, one in enumerate(self._all)}
        self._lookups: dict[Symbol, tuple[int, Value]] = {}  # {what a table of bytes gave: (it, the index)}
        self._heads = {0} | {
            one.address + one.size for one in self._all if one.id and one.mnemonic[0] in "jr"
        }  # fmt: skip
        self._heads |= {
            one.operands[0].imm for one in self._all
            if one.id and one.mnemonic[0] == "j" and one.operands and one.operands[0].type == X86_OP_IMM
        }  # fmt: skip
        self._heads |= {site.addend for site in sites if site.target_kind == "self"}
        self.is_known = True
        self.entry: dict[int, State] = {}
        self.edges: dict[int, dict[int, State]] = defaultdict(dict)  # {block: {the one before: its end}}
        self.next: dict[int, set[int]] = defaultdict(set)
        self._met: dict[int, set[Place]] = defaultdict(set)
        self._run(0)
        # The handlers of exceptions are only reached through tables that stand elsewhere.
        tables = [site.offset for site in sites if site.kind.endswith("DIR32") and self._is_apart(site.offset)]
        for head in sorted(self._heads):
            is_new = head not in self.entry and head in self._at
            if self.is_known and is_new and head < min(tables, default=len(code)):
                self._run(head)

    def _is_apart(self, offset: int) -> bool:
        """Whether a field is no part of an instruction but of a table."""
        one = self.holder(offset)
        return one is None or offset not in (one.address + one.disp_offset, one.address + one.imm_offset)

    def holder(self, offset: int) -> capstone.CsInsn | None:
        """The instruction around a field. One with id 0 stands for bytes that are none."""
        index = next((self._at[at] for at in range(offset, max(offset - 15, -1), -1) if at in self._at), None)
        if index is None:
            return None
        one = self._all[index]
        return one if one.id and offset < one.address + one.size else None

    # --- the ways through the function -----------------------------------------------------------

    def _run(self, start: int) -> None:
        self.edges[start][_OUTSIDE] = State({name: unknown(("in", start, name)) for name in REGISTERS})
        waiting, visits = [start] if self._joined(start) else [], defaultdict(int)
        while waiting:
            head = heapq.heappop(waiting)
            visits[head] += 1
            if visits[head] > _MOST_VISITS:  # they never settle: nothing is known then
                self.is_known = False
                self.entry.clear()
                return
            for after, state in self._leaving(head):
                if after not in self._at:
                    continue
                self.next[head].add(after)
                self.edges[after][head] = state
                if self._joined(after) and after not in waiting:
                    heapq.heappush(waiting, after)

    def _joined(self, head: int) -> bool:
        """Puts together what the ways into a block hold. Whether that is new."""
        states = list(self.edges[head].values())
        places = set(states[0].held).intersection(*(one.held for one in states[1:]))
        held, met = {}, self._met[head]
        for place in places:
            first = states[0].held[place]
            if place not in met and any(one.held[place] != first for one in states[1:]):
                met.add(place)
            held[place] = unknown((MEET, head, place)) if place in met else first
        ranges = dict(states[0].ranges)
        for one in states[1:]:
            ranges = either(ranges, one.ranges)
        tested = states[0].tested if len(states) == 1 else None
        # The frame's register may stand for an address on the stack that is no longer known as one.
        is_taken = any(one.is_taken for one in states) or "ebp" in met and any(
            is_frame(one.held["ebp"]) for one in states
        )
        private = frozenset.intersection(*(one.private for one in states))
        found = State(held, ranges, min(one.pushed for one in states), tested, is_taken, private)
        for place in met:
            found.forget((MEET, head, place))
        if head in self.entry and found == self.entry[head]:
            return False
        self.entry[head] = found
        return True

    def block(self, head: int) -> Iterator[capstone.CsInsn]:
        for one in self._all[self._at[head] :]:
            if not one.id or one.address != head and one.address in self._heads:
                return
            yield one

    def _leaving(self, head: int) -> list[tuple[int, State]]:
        """(the next block, what is known there) of each way out of a block."""
        state, last = self.entry[head].copy(), None
        for last in self.block(head):
            self._step(last, state)
            if last.mnemonic == "call" and _NEVER_RETURN.fullmatch(self.callee(last)):
                return []
        if last is None or last.mnemonic.startswith("ret"):
            return []
        after = last.address + last.size
        if last.mnemonic[0] != "j":
            return [(after, state)]
        if last.operands[0].type != X86_OP_IMM:
            return self._cases(last, state)
        target = last.operands[0].imm
        if last.mnemonic == "jmp":
            return [(target, state)]
        ways = (target, last.mnemonic), (after, OTHERWISE.get(last.mnemonic, ""))
        return [(to, state.copy(told(state.ranges, state.tested, jump))) for to, jump in ways]

    def _cases(self, jump: capstone.CsInsn, state: State) -> list[tuple[int, State]]:
        """The ways of a jump through a table, each with the range that the index then has."""
        op, site = jump.operands[0], self._site.get(jump.address + jump.disp_offset)
        if op.type != X86_OP_MEM or site is None or site.target_kind != "self" or op.mem.scale != 4:
            return []
        table, targets = site.addend, []
        while (one := self._site.get(table + 4 * len(targets))) and one.target_kind == "self":
            targets.append(one.addend)
        index = state.held.get(jump.reg_name(op.mem.index)) or Value()
        lookup = self._lookups.get(index.terms[0][0]) if len(index.terms) == 1 else None
        if lookup:
            index = lookup[1]
        most = next((high for low, high in [self._range(state, index)] if low == 0), None)
        if most is None:
            return [(target, state.copy()) for target in set(targets)]
        rows: dict[int, list[int]] = defaultdict(list)
        for number in range(most + 1):
            entry = self._code[lookup[0] + number] if lookup and lookup[0] + number < len(self._code) else number
            if entry < len(targets):
                rows[targets[entry]].append(number)
        return [
            (target, state.copy(narrowed(state.ranges, index, min(numbers), max(numbers))))
            for target, numbers in rows.items()
        ]

    @staticmethod
    def _range(state: State, value: Value) -> tuple[int | None, int | None]:
        least = least_of(state.ranges, value)
        return (least.const if least and not least.terms else None), most_of(state.ranges, value)

    # --- single instructions ---------------------------------------------------------------------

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

    def _read(self, one: capstone.CsInsn, op: capstone.x86.X86Op, state: State) -> Value | None:
        if op.type == X86_OP_IMM:
            site = self._site.get(one.address + one.imm_offset) if one.imm_offset else None
            return Value(site.addend, (), site.target_name) if site else Value().plus(Value(op.imm))
        place = self.place(one, op, state)
        if place is None:
            return None
        is_private = one.address in self._private
        # What a variable without an address held there says nothing of another one that has its place now.
        if place not in state.held or place in state.private and not is_private:
            state.put(place, self._new(one, place, state), is_private=is_private)
        return state.held[place]

    @staticmethod
    def _new(one: capstone.CsInsn, place: Place, state: State) -> Value:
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
        elif name in ("push", "pop"):
            self._stack(one, state)
        elif name in ("cmp", "test"):
            first, second = (self._read(one, op, state) for op in ops)
            if name == "test":
                second = Value() if first and first == second else None
            state.tested = test_of(first, second)
        else:
            self._assign(one, state)

    def _assign(self, one: capstone.CsInsn, state: State) -> None:
        ops, (_, written) = one.operands, one.regs_access()
        self._overwrite(one, state)
        result = self._result(one, state) if ops else None
        lookup = self._lookup(one, state)
        place = self.place(one, ops[0], state) if ops and one.operands[0].access & capstone.CS_AC_WRITE else None
        names = {one.reg_name(register) for register in written}
        size = self.width(one, ops[0], state) if one.mnemonic.split()[-1] in _STRINGS else None
        for register in {whole(name) for name in names} & {*REGISTERS} - {place}:
            passed = state.held[register].plus(Value(size)) if size and register in ("esi", "edi") else None
            state.held[register] = passed or self._new(one, register, state)
            if lookup:
                self._lookups[state.held[register].terms[0][0]] = lookup
        if place is not None:
            state.put(place, result or self._new(one, place, state), is_private=one.address in self._private)
            if lookup:
                self._lookups[state.held[place].terms[0][0]] = lookup
        if "eflags" in names or not keeps_flags(one.mnemonic):
            is_told = "eflags" in names and one.mnemonic != "imul" and place is not None and result
            state.tested = Test(state.held[place], 0, "result") if is_told else None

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
            used = [whole(one.reg_name(each)) for each in (op.mem.base, op.mem.index) if each]
            is_frames = any(name == "esp" or name in REGISTERS and is_frame(state.held[name]) for name in used)
            is_told = number == 0 and bool(op.access & capstone.CS_AC_WRITE)
            state.overwrite(self.address(one, op, state), op.size, is_frames=is_frames, is_told=is_told)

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
            # A register that still holds the caller's value is saved, and no argument.
            is_saved = value is not None and value.terms[:1] and value.terms[0][0][0] == "in"
            state.pushed += 0 if is_saved else 4
            if slot is not None:
                state.put(slot, value or self._new(one, slot, state))
            else:  # it may be a place that is held by another address
                state.drop(stack=False)
        else:
            place = self.place(one, op, state) if op.type == X86_OP_REG else None
            if place is None:  # one in memory
                state.private = frozenset()
                state.drop(stack=True)
            state.pushed = max(state.pushed - 4, 0)
            if place is not None:
                state.held[place] = state.held.get(slot) or self._new(one, place, state)
        state.held["esp"] = moved

    def callee(self, one: capstone.CsInsn) -> str:
        """The name of the function that a call leads to, or `__imp_` and that of another file's. Empty if unknown."""
        site = self._site.get(one.address + (one.imm_offset or one.disp_offset))
        return site.target_name if site and (one.imm_offset or site.target_name.startswith("__imp_")) else ""

    def _call(self, one: capstone.CsInsn, state: State) -> None:
        """All but a `__cdecl` function takes its arguments off the stack. It may change them,
        all that is not on the stack, and what is on it if anybody was given an address there."""
        name, top, size = self.callee(one), state.held["esp"], state.held["eax"]
        state.drop(stack=state.is_taken)
        if is_stack(top):
            state.drop_below(top.const + state.pushed)
        for lost in _LOST_IN_CALLS:
            state.held[lost] = self._new(one, lost, state)
        after = self._all[self._at[one.address] + 1 :][:1]
        is_cleared = bool(after) and after[0].mnemonic == "add" and after[0].op_str.startswith("esp,")
        room, how = _MAKES_ROOM.fullmatch(name), convention(name)
        if room and not (room[1] or size.terms or size.base) and size.const > 0:
            state.held["esp"] = top.plus(Value(-size.const))
        elif room or name and how is None:  # nobody knows where the stack ends now
            state.held["esp"] = self._new(one, "esp", state)
        elif not is_cleared and how != CDECL:
            state.held["esp"] = top.plus(Value(state.pushed))
        state.pushed, state.tested = 0, None
