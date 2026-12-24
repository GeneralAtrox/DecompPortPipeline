"""What the registers and the stack of a 32-bit Visual C++ function hold at each instruction, and in which
loops they change.

Every value is followed through the branches from the first instruction on. Where two ways meet with
different values stands a new unknown, a "meet". Comparisons and the cases of a `switch` tell the range of
an unknown. What loops do to a value is told by `msvc_loops`.
"""
from __future__ import annotations

import heapq
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from arch.base import DecoderPool
from core.schema import RelocSite
from projects.msvc_values import Range, Symbol, Terms, Value, either, least_of, most_of, narrowed, unknown

_DECODERS = DecoderPool(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
_REGISTERS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
_WHOLE = {part: f"e{name}x" for name in "abcd" for part in (f"{name}l", f"{name}h", f"{name}x")} | {
    name[1:]: name for name in _REGISTERS[4:]
}  # fmt: skip
_LOST_IN_CALLS = ("eax", "ecx", "edx")
_STACK: Symbol = ("in", 0, "esp")
_CDECL = ("@@YA", "@@SA")
MEET = "meet"
_MOST_VISITS = 60
# {jump: the (least, most) of what is compared, less the number it is compared with, if it is taken}. Of an
# unsigned comparison the least is 0 itself.
_TAKEN: dict[str, tuple[int | None, int | None]] = {
    "jl": (None, -1), "jle": (None, 0), "jg": (1, None), "jge": (0, None), "je": (0, 0),
}  # fmt: skip
OTHERWISE = {"jl": "jge", "jge": "jl", "jle": "jg", "jg": "jle", "jne": "je", "je": "jne",
              "jb": "jae", "jae": "jb", "jbe": "ja", "ja": "jbe"}  # fmt: skip
_UNSIGNED = {"jb": -1, "jbe": 0}
Place = str | int | Value
_OUTSIDE = -1  # the block ahead of the first
_FLOAT_STORES = ("fst", "fstp", "fist", "fistp")


def _is_stack(value: Value) -> bool:
    return not value.base and value.terms == ((_STACK, 1),)


@dataclass
class State:
    """`held` is what each place holds: a register, a distance from where the stack was, or an address.
    `ranges` is known of the unknowns. `tested` is the last comparison: the value, the number, and whether
    it only tells if the two are the same."""

    held: dict[Place, Value]
    ranges: dict[Terms, Range] = field(default_factory=dict)
    pushed: int = 0  # bytes since the last call
    tested: tuple[Value, int, bool] | None = None

    def copy(self, ranges: dict[Terms, Range] | None = None) -> State:
        return State(dict(self.held), dict(self.ranges) if ranges is None else ranges, self.pushed, self.tested)

    def forget(self, symbol: Symbol) -> None:
        for key in [key for key in self.ranges if any(one == symbol for one, _ in key)]:
            del self.ranges[key]


class Flow:
    """`sites` are all of the relocated fields in the `code`, whose bytes there may be anything."""

    def __init__(self, code: bytes, sites: Sequence[RelocSite]) -> None:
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
        self.edges[start][_OUTSIDE] = State({name: unknown(("in", start, name)) for name in _REGISTERS})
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
        found = State(held, ranges, min(one.pushed for one in states), tested)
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
        taken = self._told(state, last.mnemonic)
        return [(target, taken), (after, self._told(state, OTHERWISE.get(last.mnemonic, "")))]

    @staticmethod
    def _told(state: State, jump: str) -> State:
        if state.tested is None:
            return state.copy()
        value, number, is_same_only = state.tested
        if is_same_only and jump != "je":
            return state.copy()
        if jump in _UNSIGNED and number >= 0:
            return state.copy(narrowed(state.ranges, value, 0, number + _UNSIGNED[jump]))
        if jump not in _TAKEN:
            return state.copy()
        ends = (None if end is None else number + end for end in _TAKEN[jump])
        return state.copy(narrowed(state.ranges, value, *ends))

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
    def _range(state: State, value: Value) -> Range:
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
            return name if name in _REGISTERS else None
        if op.type != X86_OP_MEM or op.size != 4:
            return None
        found = self.address(one, op, state)
        return found.const if found and _is_stack(found) else found

    def _read(self, one: capstone.CsInsn, op: capstone.x86.X86Op, state: State) -> Value | None:
        if op.type == X86_OP_IMM:
            site = self._site.get(one.address + one.imm_offset) if one.imm_offset else None
            return Value(site.addend, (), site.target_name) if site else Value().plus(Value(op.imm))
        place = self.place(one, op, state)
        if place is None:
            return None
        if place not in state.held:  # an argument, or what a call may have changed
            state.held[place] = self._new(one, place, state)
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
        if name == "call":
            self._call(one, state)
        elif name in ("push", "pop"):
            self._stack(one, state)
        elif name in ("cmp", "test"):
            state.tested = None
            first, second = (self._read(one, op, state) for op in ops)
            if name == "test":
                second = Value() if first and first == second else None
            if first and second and not (second.terms or second.base):
                state.tested = first, second.const, False
        else:
            self._assign(one, state)

    def _assign(self, one: capstone.CsInsn, state: State) -> None:
        ops, (_, written) = one.operands, one.regs_access()
        self._overwrite(one, state)
        result = self._result(one, state) if ops else None
        lookup = self._lookup(one, state)
        place = self.place(one, ops[0], state) if ops and one.operands[0].access & capstone.CS_AC_WRITE else None
        names = {one.reg_name(register) for register in written}
        for whole in {_WHOLE.get(name, name) for name in names} & {*_REGISTERS} - {place}:
            state.held[whole] = self._new(one, whole, state)
            if lookup:
                self._lookups[state.held[whole].terms[0][0]] = lookup
        if place is not None:
            state.held[place] = result or self._new(one, place, state)
            if lookup:
                self._lookups[state.held[place].terms[0][0]] = lookup
        if "eflags" in names:
            state.tested = (state.held[place], 0, True) if place is not None and result else None

    def _overwrite(self, one: capstone.CsInsn, state: State) -> None:
        """Forgets the places on the stack that a number of another size, or a whole row, is written to."""
        name, ops, size = one.mnemonic, one.operands, 0
        start: Value | None = None
        if "movs" in name.split()[-1] and name != "movsx" or "stos" in name:
            start, size = state.held["edi"], 1 << 31
        elif ops and ops[0].type == X86_OP_MEM and (ops[0].access & capstone.CS_AC_WRITE or name in _FLOAT_STORES):
            start, size = self.address(one, ops[0], state), ops[0].size
        if start and _is_stack(start):
            for place in [each for each in state.held if isinstance(each, int)]:
                if start.const - 4 < place < start.const + size and (size != 4 or place != start.const):
                    del state.held[place]
        elif size:  # it may be the same memory by another address
            self._forget_memory(state)

    @staticmethod
    def _forget_memory(state: State) -> None:
        for place in [each for each in state.held if isinstance(each, Value)]:
            del state.held[place]

    def _lookup(self, one: capstone.CsInsn, state: State) -> tuple[int, Value] | None:
        """(where a table of bytes in the code is, the index) if one is read into an empty register."""
        if one.mnemonic not in ("mov", "movzx") or one.operands[1].type != X86_OP_MEM or one.operands[1].size != 1:
            return None
        site = self._site.get(one.address + one.disp_offset) if one.disp_offset else None
        if site is None or site.target_kind != "self":
            return None
        whole = _WHOLE.get(one.reg_name(one.operands[0].reg))
        if one.mnemonic == "mov" and state.held.get(whole) != Value():
            return None
        found = self.address(one, one.operands[1], state)
        return (site.addend, Value(0, found.terms).plus(Value(found.const - site.addend))) if found else None

    def _stack(self, one: capstone.CsInsn, state: State) -> None:
        is_push, op = one.mnemonic == "push", one.operands[0]
        value = self._read(one, op, state) if is_push else None
        top = state.held["esp"]
        moved = top.plus(Value(-4 if is_push else 4))
        slot = (moved if is_push else top).const if _is_stack(top) else None
        if is_push:
            # A register that still holds the caller's value is saved, and no argument.
            is_saved = value is not None and value.terms[:1] and value.terms[0][0][0] == "in"
            state.pushed += 0 if is_saved else 4
            if slot is not None:
                state.held[slot] = value or self._new(one, slot, state)
        else:
            place = self.place(one, op, state)
            state.pushed = max(state.pushed - 4, 0)
            if place is not None:
                state.held[place] = state.held.get(slot) or self._new(one, place, state)
        state.held["esp"] = moved

    def _call(self, one: capstone.CsInsn, state: State) -> None:
        """All but a `__cdecl` function takes its arguments off the stack. What it was given the
        address of may be changed, and so may all that is not on the stack."""
        site = self._site.get(one.address + 1)
        top = state.held["esp"]
        given = {"ecx", "edx", *(range(top.const, top.const + state.pushed) if _is_stack(top) else ())}
        for value in [value for place, value in state.held.items() if place in given and _is_stack(value)]:
            state.held.pop(value.const, None)
        self._forget_memory(state)
        for name in _LOST_IN_CALLS:
            state.held[name] = self._new(one, name, state)
        name = site.target_name if site else ""
        after = self._all[self._at[one.address] + 1 :][:1]
        is_cleared = bool(after) and after[0].mnemonic == "add" and after[0].op_str.startswith("esp,")
        if not (is_cleared or name and "@" not in name or any(kind in name for kind in _CDECL)):
            state.held["esp"] = state.held["esp"].plus(Value(state.pushed))
        state.pushed, state.tested = 0, None
