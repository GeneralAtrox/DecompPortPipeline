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
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import replace

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from arch.base import DecoderPool
from core.schema import RelocSite
from projects.msvc_jumps import OTHERWISE, Test, left_loose, told
from projects.msvc_locals import Locals
from projects.msvc_looks import opened, together
from projects.msvc_names import CDECL, Returned, convention, is_long_shift, registers_given, stack_bytes
from projects.msvc_state import REGISTERS, Place, State, is_frame, loose_on, lost_on, seen_on
from projects.msvc_steps import Steps, is_prolog, is_room
from projects.msvc_values import MEET, Value, either, least_of, most_of, narrowed, unknown
from projects.msvc_width import is_rest_used

_DECODERS = DecoderPool(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
# What throws, or is the C++ library's report of an index that is out of range, which does.
_NEVER_RETURN = re.compile(r"__CxxThrowException@8|\?_Xran@.+@std@@[A-Z]+")
_MOST_VISITS = 60
_OUTSIDE = -1  # the block ahead of the first
_FIRST = [("in", "esp", 1)]  # where the stack ended at first


def _sets_end(one: capstone.CsInsn) -> bool:
    """Whether an instruction puts the end of the stack elsewhere than so many bytes away."""
    if not one.id or one.mnemonic == "leave":
        return one.mnemonic == "leave"
    is_moved = one.mnemonic in ("push", "call", "ret") or one.mnemonic in ("add", "sub") and (
        one.operands[1].type == X86_OP_IMM
    )
    named = [one.reg_name(op.reg) for op in one.operands if op.type == X86_OP_REG and op.access & capstone.CS_AC_WRITE]
    return "esp" in named and not is_moved


class Flow(Steps):
    """`sites` are all of the relocated fields in the `code`, whose bytes there may be anything. `own` is what its
    instructions use on the stack."""

    returned = Returned()

    def __init__(self, code: bytes, sites: Sequence[RelocSite], own: Locals | None = None) -> None:
        super().__init__(code, {site.offset: site for site in sites}, own or Locals())
        self._all = list(_DECODERS.get(detail=True).disasm(code, 0))
        self._at = {one.address: index for index, one in enumerate(self._all)}
        self._heads = {0} | {
            one.address + one.size for one in self._all if one.id and one.mnemonic[0] in "jr"
        }  # fmt: skip
        self._heads |= {
            one.operands[0].imm for one in self._all
            if one.id and one.mnemonic[0] == "j" and not self.is_tail(one) and one.operands[0].type == X86_OP_IMM
        }  # fmt: skip
        self._heads |= {site.addend for site in sites if site.target_kind == "self"}
        self._is_framed = any(
            (one.mnemonic, one.op_str) == ("mov", "ebp, esp") or one.mnemonic == "call" and is_prolog(self.callee(one))
            for one in self._all[:4]
        )
        self.next = defaultdict(set, {head: self._nexts(head) for head in self._heads if head in self._at})
        # The handlers of exceptions are only reached through tables that stand elsewhere.
        tables = [site.offset for site in sites if site.kind.endswith("DIR32") and self._is_apart(site.offset)]
        self._end = min(tables, default=len(code))
        self.never: set[tuple[int, int]] = set()  # (block, the next) of ways that are known not to be taken
        # A function that puts the stack's end back by another register would hide a wrong guess of it.
        self._is_counted = not any(map(_sets_end, self._all))
        self._rests: dict[tuple[int, str], bool] = {}
        self._follow()

    def is_rest_used(self, one: capstone.CsInsn, part: str) -> bool:
        """Whether what a register held is still used behind an instruction that only writes a part of it."""
        key = one.address, part
        if key not in self._rests:
            self._rests[key] = is_rest_used(self._all, self._at[one.address], part, self._given_by)
        return self._rests[key]

    def _given_by(self, one: capstone.CsInsn) -> dict[str, int]:
        """{register: low bytes of it that are used elsewhere} behind a call or a return. Only a function that is not
        C++ or C may be given anything in `eax`."""
        if one.mnemonic != "call":
            return {"eax": min(self.returned.size, 4), "edx": 4 if self.returned.size >= 4 else 0}
        name = self.callee(one)
        is_other = name and convention(name) is None or is_long_shift(name)
        names = ("eax", "ecx", "edx") if is_other else ("ecx", "edx")[: registers_given(name)]
        return dict.fromkeys(names, 4)

    def _taken_off(self, call: capstone.CsInsn, depth: int) -> int | None:
        """How many bytes a function takes off the stack whose name does not tell, as a `struct` is among them: at a
        return the stack ends where it was at first, whatever way leads there. None if that leaves it open."""
        name, seen = self.callee(call), set()
        # (an instruction, how deep the stack is there but for what the function has taken, how often it did)
        waiting = [(call.address + call.size, depth, 1)] if self._is_counted else []
        while waiting:
            at, deep, count = waiting.pop()
            if at in seen or at not in self._at:
                continue
            seen.add(at)
            one = self._all[self._at[at]]
            if self._is_end(one):
                return deep // count if deep >= 0 and not deep % (4 * count) else None
            if one.mnemonic == "call" and _NEVER_RETURN.fullmatch(self.callee(one)):
                continue
            if one.mnemonic == "call" and name and self.callee(one) == name:
                count += 1
            elif (moved := self._deeper(one)) is None:
                continue
            else:
                deep += moved
            is_way = one.mnemonic[0] == "j" and one.operands[0].type == X86_OP_IMM and not self.is_tail(one)
            waiting += [(one.operands[0].imm, deep, count)] if is_way else []
            waiting += [(at + one.size, deep, count)] if one.mnemonic != "jmp" else []
        return None

    def _deeper(self, one: capstone.CsInsn) -> int | None:
        """How many bytes the stack is deeper behind an instruction. None if nobody knows."""
        name, ops = one.mnemonic, one.operands
        if not one.id or name in ("push", "pop") and ops[0].size != 4:
            return None
        if name == "call":
            callee = self.callee(one)
            sizes = (0,) if convention(callee) == CDECL else stack_bytes(callee)
            return -sizes[0] if len(sizes) == 1 and not is_room(callee) else None
        if name in ("push", "pop"):
            return 4 if name == "push" else -4
        if name in ("add", "sub") and ops[0].type == X86_OP_REG and one.reg_name(ops[0].reg) == "esp":
            return ops[1].imm if name == "sub" else -ops[1].imm
        return 0

    def _follow(self) -> None:
        """Finds what is held ahead of each block that is reached. Where the names of functions leave open which
        of several sizes they take off the stack, all are taken for the least, then all for the most: they are
        if the stack ends behind them where it has to, as errors that go one way don't make up for each other."""
        for self._takes in (min, max, None) if self._is_counted else (None,):
            self._unsure.clear()
            self._follow_once()
            if not self._unsure or self._is_level():
                return

    def _is_level(self) -> bool:
        """Whether the stack ends at every return where it was at first, and all unsure calls lead to one."""
        leads: set[int] = set()
        for head, entry in self.entry.items():
            state = entry.copy()
            for one in self.block(head):
                if self._is_end(one):
                    end = state.held["esp"]
                    if end.const or end.base or [(symbol[0], symbol[2], own) for symbol, own in end.terms] != _FIRST:
                        return False
                    leads.add(head)
                self._step(one, state)
        is_new = True
        while is_new:
            found = {head for head in self.entry if self.next[head] & leads} - leads
            leads, is_new = leads | found, bool(found)
        return self._unsure <= {one.address for head in leads for one in self.block(head)}

    def _follow_once(self) -> None:
        self._forget_all()
        self.is_known = True
        self.entry: dict[int, State] = {}
        self.edges: dict[int, dict[int, State]] = defaultdict(dict)  # {block: {the one before: its end}}
        self._met: dict[int, set[Place]] = defaultdict(set)
        seen: set[int] = set()
        for head in sorted(self._heads):
            if self.is_known and head not in seen and head in self._at and (not head or head < self._end):
                self._run(head)
                waiting = [head]  # all behind it, though it may be known that no way leads there
                while waiting:
                    if (one := waiting.pop()) not in seen:
                        seen.add(one)
                        waiting += self.next[one]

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
            if visits[head] > _MOST_VISITS:  # they never settle
                self._give_up()
                return
            leaving = {to: state for to, state in self._leaving(head) if (head, to) not in self.never}
            if any(head in self.edges[after] and after not in leaving for after in self.next[head]):
                self._give_up()
                return
            for after, state in leaving.items():
                if after not in self._at:
                    continue
                self.edges[after][head] = state
                if self._joined(after) and after not in waiting:
                    heapq.heappush(waiting, after)

    def _give_up(self) -> None:
        """Nothing is known then."""
        self.is_known = False
        self.entry.clear()

    def _joined(self, head: int) -> bool:
        """Puts together what the ways into a block hold. Whether that is new."""
        states = list(self.edges[head].values())
        places = set(states[0].held).intersection(*(one.held for one in states[1:]))
        # An address on the stack is still one of some way's, though another way put nothing there.
        places |= {
            place for one in states for place, value in one.held.items()
            if isinstance(place, int) and value.may_be_address()
        }  # fmt: skip
        held, met = {}, self._met[head]
        for place in places:
            first = states[0].held.get(place)
            if place not in met and any(one.held.get(place) != first for one in states[1:]):
                met.add(place)
            held[place] = unknown((MEET, head, place)) if place in met else first
        ranges = dict(states[0].ranges)
        for one in states[1:]:
            ranges = either(ranges, one.ranges)
        tested = states[0].tested
        if len(states) > 1:
            tested = self._tested(states, {place: held[place] for place in met & held.keys()})
        # The frame's register may stand for an address on the stack that is no longer known as one.
        is_taken = any(one.is_taken for one in states) or "ebp" in met and any(
            is_frame(one.held["ebp"]) for one in states
        )
        others = {place for one in states for place in one.held.keys() - one.private}
        private = frozenset.union(*(one.private for one in states)) - others
        pushed = frozenset.intersection(*(one.pushed for one in states))
        shared = frozenset.union(*(one.shared for one in states))
        lost = lost_on(states, held)
        bits = {made: own for made, own in states[0].bits.items() if all(one.bits.get(made) == own for one in states)}
        far = together(ranges, *((one.ranges, one.far) for one in states))
        loose = loose_on(states, ranges)
        found = State(held, ranges, pushed, tested, is_taken, private, seen_on(states), shared, lost, bits, far, loose)
        for place in met:
            found.forget((MEET, head, place))
        found.settle(is_framed=self.is_framed(found))
        if head in self.entry and found == self.entry[head]:
            return False
        self.entry[head] = found
        return True

    @staticmethod
    def _tested(states: Sequence[State], met: Mapping[Place, Value]) -> Test | None:
        """The comparison that the flags are of where ways meet: each of them has compared what then is in the same
        place with the same number."""
        tests = [one.tested for one in states]
        if None in tests or tests[0].kind == "place":
            return None
        if len({replace(one, value=Value(), also=(), is_of_bits=False) for one in tests}) > 1:
            return None
        same = [
            met[place] for place in sorted(met, key=repr)
            if all(one.held.get(place) == test.value for one, test in zip(states, tests))
        ]  # fmt: skip
        is_of_bits = all(one.is_of_bits for one in tests)
        return replace(tests[0], value=same[0], also=tuple(same[1:]), is_of_bits=is_of_bits) if same else None

    def block(self, head: int) -> Iterator[capstone.CsInsn]:
        for one in self._all[self._at[head] :]:
            if not one.id or one.address != head and one.address in self._heads:
                return
            yield one

    def _nexts(self, head: int) -> set[int]:
        """The next blocks, whatever is known there."""
        last = None
        for last in self.block(head):
            if last.mnemonic == "call" and _NEVER_RETURN.fullmatch(self.callee(last)):
                return set()
        if last is None or self._is_end(last):
            return set()
        after = {last.address + last.size}
        if last.mnemonic[0] != "j" or self.is_tail(last):
            found = after
        elif last.operands[0].type != X86_OP_IMM:
            found = {*self._targets(last)}
        else:
            found = {last.operands[0].imm} | (after if last.mnemonic != "jmp" else set())
        return {one for one in found if one in self._at}

    def _leaving(self, head: int) -> list[tuple[int, State]]:
        """(the next block, what is known there) of each way out of a block."""
        state, last = self.entry[head].copy(), None
        for last in self.block(head):
            self._step(last, state)
            if last.mnemonic == "call" and _NEVER_RETURN.fullmatch(self.callee(last)):
                return []
        if last is None or self._is_end(last):
            return []
        after = last.address + last.size
        if last.mnemonic[0] != "j" or self.is_tail(last):
            return [(after, state)]
        if last.operands[0].type != X86_OP_IMM:
            return self._cases(last, state)
        target = last.operands[0].imm
        if last.mnemonic == "jmp":
            return [(target, state)]
        if target == after:
            return [(after, state)]
        ways = (target, last.mnemonic), (after, OTHERWISE.get(last.mnemonic, ""))
        return self._told_all([(to, told(state.ranges, state.tested, jump), jump) for to, jump in ways], state)

    def _told_all(self, ways: list[tuple[int, dict | None, str]], state: State) -> list[tuple[int, State]]:
        """The ways that may be taken, by which jump, with all that is told on them of any bits of an unknown."""
        found = []
        for to, ranges, jump in ways:
            if ranges is not None and (known := self.spread(ranges, state.bits)) is not None:
                found.append((to, state.copy(known)))
                found[-1][1].far = together(known, (ranges, state.far), (known, opened(ranges, known)))
                loose = left_loose(state.ranges, state.loose, state.tested, jump, ranges) if jump else state.loose
                found[-1][1].loose = dict(loose)
        return found

    def is_tail(self, one: capstone.CsInsn) -> bool:
        """Whether a jump leads to another function, which then gives back to who has called this one."""
        if one.mnemonic[0] != "j":
            return False
        if one.operands[0].type != X86_OP_IMM:
            return not self._targets(one)
        return (site := self.number_site(one)) is not None and site.target_kind != "self"

    def _is_end(self, one: capstone.CsInsn) -> bool:
        """Whether an instruction is the last one of a function on every way."""
        return one.mnemonic.startswith("ret") or one.mnemonic == "jmp" and self.is_tail(one)

    def _targets(self, jump: capstone.CsInsn) -> list[int]:
        """Where a jump through a table leads to, or nothing if it is none."""
        op, site = jump.operands[0], self._site.get(jump.address + jump.disp_offset)
        targets: list[int] = []
        if op.type == X86_OP_MEM and site is not None and site.target_kind == "self" and op.mem.scale == 4:
            while (one := self._site.get(site.addend + 4 * len(targets))) and one.target_kind == "self":
                targets.append(one.addend)
        return targets

    def _cases(self, jump: capstone.CsInsn, state: State) -> list[tuple[int, State]]:
        """The ways of a jump through a table, each with the range that the index then has."""
        if not (targets := self._targets(jump)):
            return []
        index = state.held.get(jump.reg_name(jump.operands[0].mem.index)) or Value()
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
        return self._told_all(
            [(target, narrowed(state.ranges, index, min(own), max(own)), "") for target, own in rows.items()], state
        )

    @staticmethod
    def _range(state: State, value: Value) -> tuple[int | None, int | None]:
        return least_of(state.ranges, value), most_of(state.ranges, value)
