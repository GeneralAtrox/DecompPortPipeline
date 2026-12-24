"""What the unknowns of a function were made of, whatever made them: by any instruction, in memory, on the
stack, as a float, or by a function that was given it. A proof only follows sums and multiples. What it does
not follow is not told here either, but nothing is made of a pointer without being known for it.
"""
from __future__ import annotations

from bisect import bisect
from collections import defaultdict
from collections.abc import Callable, Collection, Hashable, Iterable

import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_REG

from projects.msvc_loops import Loops
from projects.msvc_state import REGISTERS, WHOLE, State, is_stack, writes
from projects.msvc_uses import data_of, given_to, is_cleared
from projects.msvc_values import MEET, Symbol, Value

Node = Hashable  # an unknown, or a tuple of what kind it is and where: an instruction, or some of the memory
_READS_FLAGS = ("set", "cmov", "sbb", "adc", "rcl", "rcr")
_ENDLESS = 1 << 30
_MOST_PUT = 16  # places on the stack from an address on that a function is thought to put something in
_MOST_SMALL = 1 << 16  # no address of a variable is below that
_ANYWHERE, _UNNAMED, _STACK, _SLOTS, _FLOATS = ("anywhere",), ("unnamed",), ("stack",), ("slots",), ("floats",)
_FLOAT_BACK = ("float back",)  # what a function may have given back as one
_FLAGS = ("flags", "flags ahead")
_ANSWERS = (*_FLAGS, "out")  # what is no address that was made of another one, but tells of it, or is asked for alone


class Made:
    def __init__(self, flow: Loops) -> None:
        self._flow = flow
        self._next: dict[Node, set[Node]] = defaultdict(set)  # {any: what was made of it}
        self._values: dict[Node, set[Value]] = defaultdict(set)  # {an instruction: the values that went into it}
        self._calls: set[Node] = set()
        self._known: set[Symbol] = set()
        self._written: set[tuple[int, object]] = set()  # (instruction, place in memory that it writes)
        # The unknowns in all that is read by, given to functions, or put where others may read it.
        self._shown: set[Symbol] = set()
        # {where on the stack: (the instruction, what it reads or puts there)}
        self._gets: dict[int, list[tuple[int, Node]]] = defaultdict(list)
        self._puts: dict[int, list[tuple[int, Node]]] = defaultdict(list)
        self._read_by: set[Symbol] = set()  # those that are read by as they are, and are no index
        for head in sorted(flow.entry):
            flags: Node = ("flags ahead", head)
            for one, state in flow.states(head):
                if one.mnemonic[0] != "j" and one.mnemonic != "nop":
                    flags = self._note(one, state, flags)
            for after in flow.next[head]:
                self._next[flags].add(("flags ahead", after))
        self._link_slots()
        for node, values in self._values.items():
            for symbol in {symbol for value in values for symbol, _ in value.terms}:
                self._next[symbol].add(node)
                self._link(symbol)
        for symbol in self._shown:
            self._link(symbol)

    # --- what each instruction does --------------------------------------------------------------

    def _note(self, one: capstone.CsInsn, state: State, flags: Node) -> Node:
        """Adds what an instruction makes. Gives what the flags behind it were made of."""
        name, here = one.mnemonic, ("at", one.address)
        is_call, is_float = name == "call", self._is_float(one)
        for op in one.operands if name != "lea" else ():
            if op.type == X86_OP_MEM:
                values = self._address(one, op, state)
                self._show(values)
                plain = [value for value in values if not value.base]
                self._read_by |= {symbol for value in plain for symbol, own in value.terms if own == 1}
        pools, held = self._read(one, state, is_float=is_float)
        for pool in pools:
            if pool[0] == "slot":
                self._gets[pool[1]].append((one.address, ("read", one.address)))
            else:
                self._next[pool].add(("read", one.address))
        self._next["read", one.address].add(here)
        self._next["reached", one.address].add(("read", one.address))
        self._values["reached", one.address].update(held)
        values = given_to(self._flow, one, state) if is_call else data_of(self._flow, one, state)
        values = [] if is_cleared(one) else values
        self._values[here].update(values)
        if name.startswith(_READS_FLAGS):
            self._next[flags].add(here)
        if is_float or is_call:
            self._next[_FLOATS].add(here)
            self._next[here].add(_FLOAT_BACK if is_call else _FLOATS)
        if is_float:
            self._next[_FLOAT_BACK].add(here)
        if is_call:
            self._calls.add(here)
            for number in {value.const // 4 for value in values if is_stack(value)}:
                for each in range(number, min(number + _MOST_PUT, 0)):
                    self._puts[each].append((one.address, ("out", one.address)))
            self._next[here].add(("out", one.address))
        if is_call or name == "push":
            self._show(values)
        self._write(one, state, values)
        if any(one.reg_name(each) == "eflags" for each in one.regs_access()[1]):
            self._next[here].add(("flags", one.address))
            return "flags", one.address
        return flags

    def _show(self, values: Iterable[Value]) -> None:
        self._shown |= {symbol for value in values for symbol, own in value.terms if not self.is_small(symbol, own)}

    @staticmethod
    def _is_float(one: capstone.CsInsn) -> bool:
        """Whether an instruction uses any registers but those that are followed."""
        names = [one.reg_name(op.reg) for op in one.operands if op.type == X86_OP_REG]
        return one.mnemonic[0] == "f" or any(name not in REGISTERS and name not in WHOLE for name in names)

    def _address(self, one: capstone.CsInsn, op: capstone.x86.X86Op, state: State) -> list[Value]:
        value = self._flow.address(one, op, state)
        if value is not None:
            return [value]
        return [state.held[name] for name in (one.reg_name(each) for each in (op.mem.base, op.mem.index) if each)
                if name in state.held]  # fmt: skip

    def _pools(self, start: Value | None, size: int | None, state: State, *, is_frames: bool) -> list[Node]:
        """The parts of the memory that so many bytes at an address may be of."""
        if start is not None and is_stack(start) and size is not None:
            return [("slot", number) for number in range(start.const // 4, (start.const + max(size, 1) - 1) // 4 + 1)]
        if start is not None and start.base:
            return [("variable", start.base)]
        return [_UNNAMED, *([_STACK] if is_frames else [])]

    def _read(self, one: capstone.CsInsn, state: State, *, is_float: bool) -> tuple[set[Node], list[Value]]:
        """(the parts of the memory that an instruction reads and of which nobody knows what is there, what the
        stack holds that it may read by an address that is not known to be there)"""
        found: set[Node] = set()
        held: list[Value] = []
        is_row = one.mnemonic.split()[-1].startswith("movs") and not one.mnemonic.startswith("movsx")
        stored = {number for number, _ in writes(one)} if is_float else set()
        if one.mnemonic == "pop":
            top = state.held["esp"]
            found |= {("slot", top.const // 4)} if is_stack(top) else {_STACK, _SLOTS}
        for number, op in enumerate(one.operands) if one.mnemonic not in ("lea", "call") else ():
            is_read = is_float or is_row or bool(op.access & capstone.CS_AC_READ)
            if op.type != X86_OP_MEM or op.mem.segment and not is_row or number in stored or not is_read:
                continue
            if op.size == 4 and not is_float and not is_row and self._flow.place(one, op, state) in state.held:
                continue
            start = state.held["esi"] if is_row else self._flow.address(one, op, state)
            size, is_frames = self._flow.width(one, op, state), self._flow.is_frames(one, op, state)
            if start is None or not start.base:
                reached = state.reached(start, _ENDLESS if size is None else size, is_frames=is_frames)
                held += [state.held[place] for place in reached]
            for pool in self._pools(start, size, state, is_frames=is_frames):
                found |= {pool, *({"slot": [_STACK], "variable": [_UNNAMED]}.get(pool[0], ()))}
                found |= {_ANYWHERE} if pool == _UNNAMED else {_SLOTS} if pool == _STACK else set()
        return found, held

    def _write(self, one: capstone.CsInsn, state: State, values: Collection[Value]) -> None:
        here, top = ("at", one.address), state.held["esp"]
        pools: list[Node] = []
        if one.mnemonic == "push":
            pools = [("slot", top.const // 4 - 1)] if is_stack(top) else [_STACK]
        elif one.mnemonic.split()[-1].startswith(("movs", "stos")) and not one.mnemonic.startswith("movsx"):
            pools = self._pools(state.held["edi"], self._flow.width(one, one.operands[0], state), state,
                                is_frames=True)  # fmt: skip
        for _, op in writes(one):
            is_frames = self._flow.is_frames(one, op, state)
            pools += self._pools(self._flow.address(one, op, state), op.size, state, is_frames=is_frames)
            self._written.add((one.address, self._flow.place(one, op, state)))
        for pool in pools:
            if pool[0] == "slot":
                self._puts[pool[1]].append((one.address, here))
            self._next[here].add(pool)
            self._next[pool].add(_SLOTS if pool == _STACK or pool[0] == "slot" else _ANYWHERE)
            if pool[0] in ("variable", "unnamed"):
                self._show(values)

    def _link_slots(self) -> None:
        """What is put on the stack is what is read there later on."""
        behind: dict[int, set[int]] = {}  # {block: all that a way leads to from it}
        for head in self._flow.entry:
            waiting, behind[head] = [*self._flow.next[head]], set()
            while waiting:
                if (one := waiting.pop()) not in behind[head]:
                    behind[head].add(one)
                    waiting += self._flow.next[one]
        heads = sorted(behind)
        for number, gets in self._gets.items():
            for at, node in self._puts[number]:
                head = heads[bisect(heads, at) - 1]
                for to, read in gets:
                    other = heads[bisect(heads, to) - 1]
                    if other in behind[head] or other == head and at < to:
                        self._next[node].add(read)

    # --- what the unknowns are -------------------------------------------------------------------

    def _link(self, symbol: Symbol) -> None:
        waiting = [symbol]
        while waiting:
            one = waiting.pop()
            if one in self._known:
                continue
            self._known.add(one)
            is_left = one[2] in ("ecx", "esp") and ("at", one[1]) in self._calls  # which no function gives back
            if one[0] == "made" and not is_left:
                is_read = not isinstance(one[2], str) and one[1:] not in self._written
                self._next["read" if is_read else "at", one[1]].add(one)
            for value in self._flow.came_from(one) if one[0] == MEET or one in self._flow.chosen else ():
                for came, _ in value.terms:
                    self._next[came].add(one)
                    waiting.append(came)

    def _of(self, starts: Iterable[Node], is_cut: Callable[[Node], bool]) -> set[Node]:
        """All that was made of these, but by way of what is cut."""
        found, waiting = set(), [one for one in starts if not is_cut(one)]
        while waiting:
            one = waiting.pop()
            if one not in found:
                found.add(one)
                waiting += [each for each in self._next[one] if not is_cut(each)]
        return found

    def is_small(self, symbol: Symbol, factor: int = 1) -> bool:
        """Whether an unknown has too few bits to be more than an index in a sum. Several such may still be put
        together to an address."""
        return self._flow.small.get(symbol, _MOST_SMALL) * abs(factor) < _MOST_SMALL

    def _is_far(self, one: Node) -> bool:
        """Whether something is made by a function, or may be anywhere in the memory."""
        is_anywhere = one in (_ANYWHERE, _UNNAMED, _STACK, _SLOTS) or one[0] == "reached"
        return is_anywhere or one[0] in _ANSWERS or one in self._calls

    def of_name(self, name: str) -> set[Node]:
        """What the address of a variable went into on some way, and all that was made of that, but by functions or
        by way of what may be anywhere in the memory."""
        return self._of(self._given(lambda value: self._flow.is_from(value, name)), self._is_far)

    def of_walk(self, unknowns: Iterable[Symbol]) -> set[Node]:
        """All that was made of a walk's pointers and of how often it went round."""
        for one in unknowns:
            self._link(one)
        return self._of(unknowns, lambda one: False)

    def _moves_on(self, one: Node) -> bool:
        """Whether something is made of what it was a round before."""
        return one in self._of(self._next.get(one, ()), self._is_far)

    def indexes_of_walk(self, unknowns: Iterable[Symbol]) -> set[Node]:
        """What instructions made of a walk's pointers or of its rounds that no proof follows, and where ways meet
        with that. An index that moves itself on in a loop is left out: it is no walk's any more."""
        made = [one for one in self._of(unknowns, self._is_far) if one[0] == "made"]
        found = self._of(made, self._is_far)
        return {one for one in found if one[0] == "made" or one[0] == MEET and not self._moves_on(one)}

    def is_given_back(self, is_asked: Callable[[Value], bool]) -> bool:
        """Whether anything that a function made, which was given an address that is asked for, may be an address
        again: it is read by, given to another function, or put where others may read it. That may be any other
        address, whatever type the function gives back. What it only put on the stack has to be read by as it is."""
        given = self._calls & self._of(self._given(is_asked), lambda one: one[0] in _ANSWERS)
        put = {each for one in given for each in self._next[one] if each[0] == "out"}
        back, by_put = self._of(given, lambda one: one[0] in _ANSWERS), self._of(put, lambda one: one[0] in _FLAGS)
        return not self._shown.isdisjoint(back) or not self._read_by.isdisjoint(by_put)

    def _given(self, is_asked: Callable[[Value], bool]) -> list[Node]:
        return [node for node, values in self._values.items() if any(map(is_asked, values))]
