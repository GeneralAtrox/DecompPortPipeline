"""Follows `this`, arguments and results through one x86-32 function: see `cold_facts` for the
values that registers and stack slots can have."""
from __future__ import annotations

from collections import defaultdict

from symbols.cold_ahead import copied_bytes, is_copying
from symbols.cold_code import REGISTERS, Block, ColdCode, Insn, Mem
from symbols.cold_facts import LEFT, X87, CallSite, State, Summary, plain
from symbols.cold_stack import Stack, drop_below

_MAX_VISITS = 4  # of one block, each with other registers holding objects
_MAX_LATER = 64  # instructions, from which on no further block is looked at
_MAX_ALLOCATION = 0x100000
_MAX_ROOM = 0x400  # bytes that one `sub esp` makes for arguments
_MAX_ARGUMENTS = 0x400  # bytes that are looked through for one call
_READ_ONLY = frozenset({"cmp", "test", "bt", "push"})
_WRITE_ONLY = frozenset({"mov", "movzx", "movsx", "lea", "pop", "bsf", "bsr"})


class Flow(Stack):
    """Runs over every path of a function, with `run`."""

    def run(self, code: ColdCode, fp: int = 0) -> Summary:
        self.code, self.out = code, Summary(code.va)
        state = State()
        state.fp = fp
        self._fp_base, self._opening = fp, True
        work, seen = [(code.va, state)], defaultdict(set)
        while work:
            at, state = work.pop()
            block, key = code.blocks.get(at), state.key()
            if block is None or key in seen[at] or len(seen[at]) >= _MAX_VISITS:
                continue
            seen[at].add(key)
            self._block(block, state)
            for after in reversed(block.after):
                work.append((after, state.copy()))
        return self.out

    def _block(self, block: Block, state: State) -> None:
        self.state = state
        for index, insn in enumerate(block.insns):
            name, self._after = insn.name, (block, index + 1)
            if self._opening:
                self._opening = name in ("push", "sub") or name == "mov" and (
                    insn.ops[0] == "ebp" or any(getattr(op, "base", "") == "fs" for op in insn.ops)
                )
            if name == "mov" and getattr(insn.ops[0], "base", "") == "fs":
                state.pushes.clear()  # they were the record of an exception handler
            if name == "call":
                self._call(insn, self._later())
            elif name == "ret":
                self._return()
            elif name == "jmp":
                self._jump(insn)
            elif name[0] == "f" or name == "wait":
                self._float(insn)
            elif "s" in name and name.split()[-1][:4] in ("movs", "stos", "scas", "cmps", "lods") and (
                name != "movsx"
            ):
                self._string(insn)
            else:
                getattr(self, f"_do_{name}", self._other)(insn)

    def _later(self) -> list[Insn]:
        """What runs next, for sure: the rest of the block, and of those that nothing else can follow."""
        block, index = self._after
        found, seen = block.insns[index:], {block.va}
        while len(block.after) == 1 and block.after[0] not in seen and len(found) < _MAX_LATER:
            if block.insns[-1].name == "jmp":
                del found[-1:]
            block = self.code.blocks[block.after[0]]
            seen.add(block.va)
            found += block.insns
        return found

    # --- instructions -------------------------------------------------------------------------

    def _other(self, insn: Insn) -> None:
        """Two operands, the first is changed; a single one is changed too. `push` is apart."""
        name, ops = insn.name, insn.ops
        if not ops:
            return
        target, *sources = ops
        for source in sources:
            self._value(source, name)
        if isinstance(target, int):
            return
        if name in ("idiv", "div", "mul", "imul") and not sources:
            self._value(target, name)
            self._read("eax")
            self._write("eax")
            self._write("edx", None, False)
            return
        if name not in _WRITE_ONLY and not name.startswith("set"):
            self._value(target, name)
        if name in _READ_ONLY or name[0] == "j":
            return
        if isinstance(target, Mem):
            self._store(target, None, self._kind(name, target.size))
        else:
            self._write(target)

    def _do_mov(self, insn: Insn) -> None:
        target, source = insn.ops
        value, state = self._value(source), self.state
        if source == "esp" and target != "ebp" and (
            state.sp in state.pushes or any(state.sp == one[0] for one in state.open + state.spent)
        ):
            state.stack.pop(state.sp, None)  # an argument is about to be made there
        if value and value[0] == "S" and target != "ebp" and not isinstance(target, Mem):
            self._take_address(value[1], False)
        if isinstance(target, Mem):
            self._store(target, value, self._kind("mov", target.size))
        else:
            self._write(target, value)

    def _do_lea(self, insn: Insn) -> None:
        target, place = insn.ops
        at = self._address(place, is_access=False)
        if at and place.index is None:
            if at[0] == "P" and at[2]:
                self._touch(at, "lea")
            elif at[0] == "S" and at[1] >= 4:
                self._touch(at, "i4")
            elif at[0] == "S":
                self._take_address(at[1], True)
        self._write(target, at if place.index is None else None)

    def _change(self, insn: Insn, sign: int) -> None:
        target, amount = insn.ops[0], insn.ops[1] if len(insn.ops) > 1 else 1
        if isinstance(target, Mem) or REGISTERS.get(target, ("", 0))[1] != 4:
            return self._other(insn)
        if target == amount and sign < 0:
            return self._write(target, ("K", 0))
        value, by = self._read(target), self._value(amount, insn.name)
        moved = None
        if value and by and by[0] == "K" and value[0] in "PSK":
            step = by[1] - (by[1] >> 31 << 32)
            moved = (*value[:-1], value[-1] + sign * step)
            if value[0] == "K":
                moved = ("K", moved[1] & 0xFFFFFFFF)
        self._write(target, moved)
        if target not in ("esp", "ebp") and moved and moved[0] == "S":
            self._take_address(moved[1], True)
        if target == "esp" and moved:
            for at in range(moved[1], min(value[1], moved[1] + 0x400), 4):
                self.state.stack.pop(at, None)  # new locals hold nothing yet
            drop_below(self.state, moved[1])

    def _do_add(self, insn: Insn, sign: int = 1) -> None:
        state, size, later = self.state, insn.ops[-1], self._later()
        size = -sign * (size - (size >> 31 << 32)) if isinstance(size, int) else 0  # `add esp, -8` too
        is_room = (
            insn.ops[0] == "esp" and state.sp is not None and 0 < size <= _MAX_ROOM and size % 4 == 0
            and (self._opens_with_arguments if self._opening else self._is_for_arguments)(size, later)
        )  # fmt: skip
        if is_room:
            self._note_room(size, later)
        self._change(insn, sign)
        if is_room:
            state.pushes += range(state.sp + size - 4, state.sp - 1, -4)

    def _do_sub(self, insn: Insn) -> None:
        self._do_add(insn, -1)

    _do_inc, _do_dec = _do_add, _do_sub

    def _constant(self, insn: Insn) -> None:
        """`xor r, r`, `and r, 0` and `or r, -1` set a register without using what it held."""
        target, source = insn.ops
        fixed = {"xor": target == source, "and": source == 0, "or": source == 0xFFFFFFFF}
        if isinstance(target, str) and fixed[insn.name]:
            self._write(target, ("K", 0xFFFFFFFF if insn.name == "or" else 0))
        elif insn.name == "and" and target == "eax" and source == 0xFF and self.state.eax[0] == "call":
            self._read("al")
            self._write("eax")
        else:
            self._other(insn)

    _do_xor = _do_and = _do_or = _constant

    def _do_push(self, insn: Insn) -> None:
        state, source, later = self.state, insn.ops[0], self._later()
        opening, is_room = self._opening and source in ("ecx", "edx"), False  # for a local, more often
        held = state.regs.get(source)
        is_beside = held == ("P", "T", 0) and self._is_beside_object(later)
        if opening and self._opens_with_arguments(4, later):
            opening, value, is_room = False, None, True
        elif not opening and self._can_make_room(source) and self._only_makes_room(later):
            value, is_room = None, True  # `push ecx; fstp [esp]` passes a `float`, not `ecx`
            self._note_room(4, later)
        else:
            value = held if opening or is_beside else self._value(source, "push")
        if opening and (self.is_unoptimised or self._only_makes_room(later, True)):
            value = None  # what is to be kept is stored with a `mov` after this
        elif opening:
            opening = self._is_touched(4) or not self._has_object(later)  # else an argument next to it
        if state.sp is None:
            return
        if source == "esp":
            self._take_address(state.sp, False)
        if value == ("P", "T", 0) and (opening or is_beside):
            value = ("R", value, is_beside)
        state.sp -= 4
        state.stack[state.sp] = value
        if is_room:
            del state.stack[state.sp]  # as `sub esp` leaves it
        if not (value and value[0] == "E" or opening):
            state.pushes.append(state.sp)

    def _do_pop(self, insn: Insn) -> None:
        state = self.state
        value = None
        if state.sp is not None:
            value = state.stack.get(state.sp)
            state.sp += 4
            drop_below(state, state.sp)
        if insn.ops[0] == "ecx" and value and value[0] == "S":
            value = None  # a clean-up: that was the place for the callee's result
        if value and value[0] == "R" and value[2]:
            value = None  # so is this
        if isinstance(insn.ops[0], str):
            self._write(insn.ops[0], value, on_purpose=False)

    def _do_leave(self, _: Insn) -> None:
        base = self.state.regs.get("ebp")
        self.state.sp = base[1] + 4 if base and base[0] == "S" else None
        self.state.regs["ebp"] = None

    def _do_cdq(self, _: Insn) -> None:
        self._write("edx", None, False)  # `eax` stays what it was

    def _do_nop(self, _: Insn) -> None:
        pass

    def _string(self, insn: Insn) -> None:
        name, state = insn.name, self.state
        operation, to, count = name.split()[-1][:4], state.regs.get("edi"), state.regs.get("ecx")
        for register, used in (
            ("esi", operation in ("movs", "cmps", "lods")), ("edi", operation != "lods"),
            ("eax", operation in ("stos", "scas")), ("ecx", " " in name),
        ):  # fmt: skip
            if not used:
                continue
            value = self._read(register, register in ("esi", "edi"))
            if register in ("esi", "edi"):
                self._touch(value, "lea")
            if register != "eax":
                state.regs[register] = None
        size = copied_bytes(insn, count[1] if count and count[0] == "K" else None) if is_copying(insn) else 0
        if is_copying(insn) and to and to[0] == "S":  # a `struct`, that can be an argument
            places = range(to[1] - to[1] % 4, to[1] + min(size, _MAX_ARGUMENTS), 4) if size else range(0)
            state.stack.update(dict.fromkeys(at for at in places if at in state.stack or at >= 4))
            state.regs["edi"] = ("S", to[1] + size) if size else None
            self._written(places)
        elif size and to and to[0] in "AB":  # where a result goes, or the like
            end = size + sum(to[2:])
            self.out.fills.add((to[1], end))
            state.regs["edi"] = ("B", to[1], end)

    def _float(self, insn: Insn) -> None:
        name, state = insn.name, self.state
        need, change = X87.get(name, (1, 0))
        if state.fp < need and state.fp_call is not None:
            self.out.results.add((state.fp_call, "fp"))
            state.fp, state.fp_call = state.fp + 1, None
        state.fp = max(state.fp, need) + change
        for operand in insn.ops:
            if isinstance(operand, Mem):
                kind = self._kind(name, operand.size)
                if name.startswith(("fst", "fist")):
                    self._store(operand, None, kind)
                elif operand.size in (2, 4, 8):
                    self._load(operand, kind)
        if insn.ops == ("ax",):
            self._write("eax", None, False)

    # --- calls and returns --------------------------------------------------------------------

    def _call(self, insn: Insn, after: list[Insn]) -> None:
        state, out, operand = self.state, self.out, insn.ops[0]
        self._note_virtual(operand)
        target = operand if isinstance(operand, int) else 0
        if isinstance(operand, Mem):
            place = self._address(operand)
            target = place[1] if place and place[0] == "K" else 0  # an import, by its slot
            self._touch(place, "p4")
        elif isinstance(operand, str) and (value := self._read(operand)) and value[0] == "F":
            out.pointers.add(value[1:])
        if target in self.helpers:
            return self._frame_helper(self.helpers[target])
        function = target if isinstance(operand, int) else 0
        made, cleaned = self._new_object(function), self._cleaned_behind(after, function)
        self._gather_arguments(function, cleaned)
        # What lies there before a callee without arguments is for a call around this one: `f(g(), a)`.
        pushed, pops = 0 if function in self.takes_none else len(state.pushes), self.pops.get(function)
        if cleaned and not pops:  # nor is the rest, behind the clean-up for this one
            pushed = min(pushed, cleaned // 4)
        if made is not None:
            pushed = (made.start - state.sp) // 4
        idle = "ecx" not in state.fresh and state.regs.get("ecx") == ("P", "T", 0)
        out.calls.append(CallSite(
            insn.va, target, frozenset(state.fresh), pushed, cleaned, idle, state.fp > 0, self._held()
        ))  # fmt: skip
        self._pass_on(target)
        if pops is None:
            pops = 0 if cleaned is not None else self._pops_unknown(after)
        top = state.stack.get(state.sp) if pushed else None
        if top is None and not pushed and "ecx" in state.fresh:
            top = state.regs.get("ecx")
        if state.sp is not None:
            size = pops or (0 if function in self.takes_none else self._size_on_stack(target, cleaned))
            for at in range(state.sp, state.sp + min(max(size, cleaned or 0), _MAX_ARGUMENTS), 4):
                value = state.stack.get(at)
                self._note_entry(value)
                if target and at < state.sp + size:
                    out.passed.add((target, at - state.sp + 4, plain(value)))
            state.sp += pops
            drop_below(state, state.sp)
        if made is not None:
            if not pops and cleaned is None:
                self._settle_arguments(function, made.start)
            self._made(made, after)
        elif not pops and cleaned is None:  # one `add esp` comes later, for several calls
            self._settle_arguments(function)
        elif not pops and 0 < cleaned < 4 * len(state.pushes):  # the rest is for a call around this one
            self._give_back(self._reachable())
        given = state.regs.get("ecx")
        state.regs["ecx"], state.regs["edx"] = LEFT, None
        state.regs["eax"] = given if target in self.returns_this else None
        if target not in self.returns_this and (
            top and top[0] == "K" and 4 <= top[1] < _MAX_ALLOCATION
        ):
            out.allocations[insn.va] = (top[1], target)
            state.regs["eax"] = ("P", ("N", insn.va), 0)
        state.fresh.clear()
        state.eax, state.fp_call = ("call", target), target
        state.fp = max(state.fp + self.fp_change.get(target, 0), 0)

    def _size_on_stack(self, target: int, cleaned: int | None) -> int:
        """Bytes of arguments for a callee that leaves them there. One `add esp` behind the last of
        several calls cleans up for all of them: nothing follows the first ones, too much the last."""
        known = self.argument_bytes.get(target, 0)
        return min(known, cleaned) if known and cleaned else known or cleaned or 0

    def _frame_helper(self, kind: str) -> None:
        state = self.state
        size = state.regs.get("eax")
        state.regs["eax"], state.eax = None, ("junk",)
        if state.sp is None:
            return
        if kind == "prolog":  # as `push ebp; mov ebp, esp` and a handler's record would do
            state.regs["ebp"] = ("S", state.sp - 4)
            state.sp -= 16
        else:
            state.sp = state.sp - size[1] if size and size[0] == "K" else None

    def _pass_on(self, target: int) -> None:
        """Note what a callee gets in `ecx` and `edx`."""
        value = plain(self.state.regs.get("ecx"))
        if value and value[0] == "A":
            self.out.builds.add((value[1], target))
        if value and value[0] == "P":
            self.out.events.setdefault(("call", value[1], value[2], target))
            if value[1:] == ("T", 0):
                self.out.forwards["ecx"].add(target)
        elif value and value[0] == "K" and self.is_data(value[1]):
            self.out.events.setdefault(("call", value, 0, target))
        elif value and value[0] == "F" and "ecx" in self.state.fresh:
            if target:
                self.out.receivers.add((*value[1:], target))
            else:
                self.out.pointers.add(value[1:])
        if self.state.regs.get("edx") == ("P", "D", 0):
            self.out.forwards["edx"].add(target)

    def _jump(self, insn: Insn) -> None:
        operand = insn.ops[0] if insn.ops else None
        if operand in self.code.tails:
            self._pass_on(operand)
            self.out.returns_of.add(operand)
        elif isinstance(operand, Mem):
            self._address(operand)

    def _return(self) -> None:
        state, out = self.state, self.out
        out.fp_change = state.fp - self._fp_base
        # Not optimised, `eax` often still has the address that the last store went to.
        is_result = not self.is_unoptimised or state.eax == ("w", 4)
        out.returns_this |= is_result and state.regs.get("eax") == ("P", "T", 0)
        if state.fp > self._fp_base:
            out.returns.add("fp")
        elif state.eax[0] == "call":
            out.returns_of.add(state.eax[1])
        elif state.eax[0] == "w":
            out.returns.add({4: "eax", 2: "ax", 1: "al"}[state.eax[1]])
        else:
            out.returns.add("junk")
