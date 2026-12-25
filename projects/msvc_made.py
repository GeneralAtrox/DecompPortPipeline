"""What the unknowns of a function were made of, whatever made them: by any instruction, in memory, on the
stack, as a float, or by a function that was given it. A proof only follows sums and multiples. What it does
not follow is not told here either, but nothing is made of a pointer without being known for it.
"""
from __future__ import annotations

from bisect import bisect
from collections import defaultdict
from collections.abc import Callable, Collection, Hashable, Iterable, Iterator, Mapping, Sequence

import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_REG

from projects.msvc_given import Leads, Open, all_lead, open_to
from projects.msvc_loops import Loops
from projects.msvc_names import may_be_address, returned_by
from projects.msvc_parts import whole_of
from projects.msvc_state import REGISTERS, WHOLE, State, is_stack, writes
from projects.msvc_uses import data_of, given_to, is_cleared
from projects.msvc_values import MEET, Symbol, Value, unknown

Node = Hashable  # an unknown, or a tuple of what kind it is and where: an instruction, or some of the memory
_READS_FLAGS = ("set", "cmov", "sbb", "adc", "rcl", "rcr")
_ENDLESS = 1 << 30
_MOST_SMALL = 1 << 16  # no address of a variable is below that
ANYWHERE, UNNAMED, _STACK, _SLOTS, FLOATS = ("anywhere",), ("unnamed",), ("stack",), ("slots",), ("floats",)
_FLOAT_BACK = ("float back",)  # what a function may have given back as one
FLAGS = ("flags", "flags ahead")  # what is no address that was made of another one, but tells of it


class Made:
    """`sizes` are those of the unit's own variables, and `leads` tells whether one has a pointer in it."""

    def __init__(self, flow: Loops, sizes: Mapping[str, int], leads: Leads = all_lead) -> None:
        self._flow, self._sizes = flow, sizes
        self._next: dict[Node, set[Node]] = defaultdict(set)  # {any: what was made of it}
        self._values: dict[Node, set[Value]] = defaultdict(set)  # {an instruction: the values that went into it}
        self._calls: set[Node] = set()
        self._writers: set[Node] = set()  # those by which anything on the stack may be written that has an address
        self._known: set[Symbol] = set()
        self._written: set[tuple[int, object]] = set()  # (instruction, place in memory that it writes)
        self._shown: set[Value] = set()  # all that is given to functions, or put where others may read it
        self._reads: set[tuple[Value, int]] = set()  # (address, bytes) of all that is read or written by
        self._away: dict[Node, list[Node]] = {}  # {an instruction: the memory it writes that nobody follows}
        self._shared: dict[int, Node] = {}  # {an instruction: what it reads, which a function may have written}
        self._returned: list[Value] = []  # what the function gives back
        self._back: dict[Value, set[Symbol]] = {}  # {any of that: the unknowns in it that may be of an address}
        self._numbers: set[Symbol] = set()  # what functions give back whose names say that it is a number
        # {where on the stack: (the instruction, what it reads or puts there)}
        self._gets: dict[int, list[tuple[int, Node]]] = defaultdict(list)
        self._puts: dict[int, list[tuple[int, Node]]] = defaultdict(list)
        self._floats: dict[int, str] = {}  # {what reads a variable that is a float by its name: that variable}
        # (an instruction that puts no float into memory, the variable it writes or none if that is not known)
        self._others: list[tuple[Node, str]] = []
        self._float_makers: list[Node] = []  # whatever leaves a float in a register, but calls
        self._opened: list[tuple[Node, Open]] = []  # (a call, what it was given to write by)
        self._taken = self._addresses()
        for head in sorted(flow.entry):
            flags: Node = ("flags ahead", head)
            for one, state in flow.states(head):
                if one.mnemonic != "nop" and (one.mnemonic[0] != "j" or flow.is_tail(one)):
                    flags = self._note(one, state, flags)
            for after in flow.next[head]:
                self._next[flags].add(("flags ahead", after))
        self._behind = self._ways_behind()
        self._heads = [*self._behind]
        self._link_slots()
        self._link_calls()
        self._link_floats(leads)
        self._back = self._given_back()
        for node, values in self._values.items():
            for symbol in {symbol for value in values for symbol, _ in value.terms}:
                self._next[symbol].add(node)
                self._link(symbol)
        for symbol in {symbol for value in self._seen() for symbol, _ in value.terms}:
            self._link(symbol)

    # --- what each instruction does --------------------------------------------------------------

    def _note(self, one: capstone.CsInsn, state: State, flags: Node) -> Node:
        """Adds what an instruction makes. Gives what the flags behind it were made of."""
        name, here = one.mnemonic, ("at", one.address)
        is_tail = self._flow.is_tail(one)
        is_call, is_float = name == "call" or is_tail, self._is_float(one)
        for op in one.operands if name != "lea" else ():
            if op.type == X86_OP_MEM:
                width = self._flow.width(one, op, state)
                width = _ENDLESS if width is None else width
                self._reads |= {(value, width) for value in self._address(one, op, state)}
        pools, held = self._read(one, state, is_float=is_float)
        for pool in pools:
            if pool[0] == "slot":
                self._gets[pool[1]].append((one.address, ("read", one.address)))
            else:
                self._next[pool].add(self._loaded(one))
        # A function that anybody gave an address on the stack may write there later on, whatever it is given itself.
        is_open = state.is_taken and not self._flow.is_private(one)
        if any(is_open if pool[0] == "slot" else pool not in (_STACK, _SLOTS) for pool in pools):
            self._shared[one.address] = self._loaded(one)
        self._next["read", one.address].add(here)
        self._next["reached", one.address].add(("read", one.address))
        self._values["reached", one.address].update(held)
        values = given_to(self._flow, one, state) if is_call else data_of(self._flow, one, state)
        values = [] if is_cleared(self._flow, one) else values
        self._values[here].update(values)
        if name.startswith(_READS_FLAGS):
            self._next[flags].add(here)
        if is_call:
            self._next[here].add(("float of", one.address))
        elif is_float:
            self._next[FLOATS].add(here)
            self._next[here].add(FLOATS)
            self._next[_FLOAT_BACK].add(here)
            self._float_makers.append(here)
        if is_call:
            self._calls.add(here)
            self._opened.append((here, open_to(self._flow, one, state)))
            self._writers |= {here} if state.is_taken else set()
        if is_call or name == "push":
            self._shown.update(values)
        if is_call:
            back = [("made", one.address, each) for each in ("eax", "edx")]
            self._next["float of", one.address].add(_FLOAT_BACK)
            is_address = returned_by(self._flow.callee(one)).is_address
            self._numbers |= set() if is_address else {*back, ("float of", one.address)}
            self._returned += self._of_result([unknown(each) for each in back]) if is_tail else []
        elif name.startswith("ret"):
            self._returned += self._of_result([state.held[each] for each in ("eax", "edx")])
        self._write(one, state, values)
        if any(one.reg_name(each) == "eflags" for each in one.regs_access()[1]):
            self._next[here].add(("flags", one.address))
            return "flags", one.address
        return flags

    def _of_result(self, held: Sequence[Value]) -> list[Value]:
        """Those of `eax` and `edx` that the function's result is in."""
        return [value for value, end in zip(held, (4, 8)) if self._flow.returned.size >= end]

    def _given_back(self) -> dict[Value, set[Symbol]]:
        """What the function gives back that may be an address: who has called it may do anything with that. If its name
        says that it is a number, all that it is put together from has to be known for one on each way, however often
        it is in there: what another function gave as a number, or what has few bits."""
        if self._flow.returned.is_address:
            return {one: {symbol for symbol, _ in one.terms} for one in self._returned}
        found = {one for value in self._returned for one in self._flow.sources(value) or {value}}
        return {one: {symbol for symbol, _ in one.terms if not self._is_number(symbol, one)} for one in found}

    def _is_number(self, symbol: Symbol, value: Value) -> bool:
        """What has few bits is one as long as nothing in the value makes more of it: another such one, a number, or
        anything that nobody knows the most of, though that is a number itself."""
        is_told = symbol[0] == MEET and bool(self._flow.came_from(symbol))  # by what it was on each way
        if is_told or symbol in self._numbers:
            return True
        if symbol not in self._flow.small:
            return False
        most = abs(value.const)
        for one, own in value.terms:
            known = self._flow.bits_of(one, is_near=True)
            if known is not None and None not in known[:2]:
                most += max(abs(known.least), abs(known.most)) * abs(own)
            elif not self._flow.came_from(one):
                return False
        return most < _MOST_SMALL

    def _seen(self) -> Iterator[Value]:
        yield from self._shown
        yield from self._back
        yield from (value for value, _ in self._reads)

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

    def _loaded(self, one: capstone.CsInsn) -> Node:
        """What an instruction reads. A float that is read from memory is one already, whoever has put it there, if it is
        read from a variable whose name says so, and whose address nobody was given here. By a pointer, or from the stack,
        it may be all that was put there."""
        is_float = one.mnemonic[0] == "f" and not one.mnemonic.startswith("fi")
        site = self._flow.named(one)
        if is_float:
            is_moved = any(op.type == X86_OP_MEM and op.mem.index + op.mem.base for op in one.operands)
            is_float = site is not None and not may_be_address(site.target_name, is_row=is_moved or bool(site.addend))
            is_float = is_float and site.target_name not in self._taken
        if is_float:
            self._floats[one.address] = site.target_name
        self._next["loaded", one.address].add(("read", one.address))
        return "loaded" if is_float else "read", one.address

    def _pools(self, start: Value | None, size: int | None, state: State, *, is_frames: bool) -> list[Node]:
        """The parts of the memory that so many bytes at an address may be of."""
        if start is not None and is_stack(start) and size is not None:
            return [("slot", number) for number in range(start.const // 4, (start.const + max(size, 1) - 1) // 4 + 1)]
        if start is not None and start.base:
            return [("variable", start.base)]
        return [UNNAMED, *([_STACK] if is_frames else [])]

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
        for number, op in enumerate(one.operands) if one.mnemonic not in ("lea", "call") and one.mnemonic[0] != "j" else ():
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
                found |= {pool, *({"slot": [_STACK], "variable": [UNNAMED]}.get(pool[0], ()))}
                found |= {ANYWHERE} if pool == UNNAMED else {_SLOTS} if pool == _STACK else set()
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
            is_frames = state.is_taken or self._flow.is_frames(one, op, state)
            pools += self._pools(self._flow.address(one, op, state), op.size, state, is_frames=is_frames)
            self._written.add((one.address, self._flow.place(one, op, state)))
            at = self._flow.address(one, op, state)
            self._written |= {(one.address, at.const)} if at is not None and is_stack(at) else set()
        for pool in pools:
            if pool[0] == "slot":
                self._puts[pool[1]].append((one.address, here))
            self._next[here].add(pool)
            self._next[pool].add(_SLOTS if pool == _STACK or pool[0] == "slot" else ANYWHERE)
            if pool[0] in ("variable", *UNNAMED) and not self._is_float(one):
                self._others.append((here, pool[1] if pool != UNNAMED else ""))
            if pool[0] != "slot":
                self._shown.update(values)
                self._away.setdefault(here, []).append(pool)

    def _link_slots(self) -> None:
        """What is put on the stack is what is read there later on."""
        for number, gets in self._gets.items():
            for at, node in self._puts[number]:
                self._next[node] |= {read for to, read in gets if self._is_behind(at, to)}

    def _link_calls(self) -> None:
        """What a function was given it may put where others find it: whatever is read there behind it."""
        for call in self._calls:
            self._next[call] |= {read for at, read in self._shared.items() if self._is_behind(call[1], at)}
            for maker in self._float_makers:
                if self._is_behind(maker[1], call[1]):
                    self._next[maker].add(call)

    def _link_floats(self, leads: Leads) -> None:
        """What is no float and is put into a variable that is one, or may be, is what is read there behind it. A function
        that has a pointer to follow may put there what it was given, or what others were given or have left ahead of it."""
        writers = [*self._calls, *dict.fromkeys(node for node, _ in self._others)]
        for call, given in self._opened if self._floats else ():
            reads = [("read", at) for at in self._floats if self._is_behind(call[1], at)]
            for node in writers if reads and given.leads_on(leads) else ():
                if node == call or self._is_behind(node[1], call[1]):
                    self._next[node].update(reads)
        for at, name in self._floats.items():
            for node, own in self._others:
                if own in (name, "") and self._is_behind(node[1], at):
                    self._next[node].add(("read", at))

    def _addresses(self) -> set[str]:
        """The variables of which an instruction makes the address, for whoever then may write there."""
        found: set[str] = set()
        for head in self._flow.entry:
            for one in self._flow.block(head):
                site = self._flow.named(one) if one.mnemonic == "lea" else self._flow.number_site(one)
                found |= {site.target_name} if site is not None and one.mnemonic != "cmp" else set()
        return found

    def _ways_behind(self) -> dict[int, set[int]]:
        """{block: all that a way leads to from it}"""
        behind: dict[int, set[int]] = {}
        for head in sorted(self._flow.entry):
            waiting, behind[head] = [*self._flow.next[head]], set()
            while waiting:
                if (one := waiting.pop()) not in behind[head]:
                    behind[head].add(one)
                    waiting += self._flow.next[one]
        return behind

    def _is_behind(self, at: int, to: int) -> bool:
        """Whether a way leads from one instruction to another."""
        head, other = (self._heads[bisect(self._heads, one) - 1] for one in (at, to))
        return other in self._behind[head] or other == head and at < to

    # --- what the unknowns are -------------------------------------------------------------------

    def _link(self, symbol: Symbol) -> None:
        waiting = [symbol]
        while waiting:
            one = waiting.pop()
            if one in self._known:
                continue
            self._known.add(one)
            if (inner := whole_of(one)) is not None:
                self._next[inner].add(one)
                waiting.append(inner)
                continue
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
        is_anywhere = one in (ANYWHERE, UNNAMED, _STACK, _SLOTS) or one[0] == "reached"
        return is_anywhere or one[0] in FLAGS or one in self._calls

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

    def _given(self, is_asked: Callable[[Value], bool]) -> list[Node]:
        return [node for node, values in self._values.items() if any(map(is_asked, values))]
