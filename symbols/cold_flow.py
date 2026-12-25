"""Follows `this`, arguments and results through one x86-32 function: see `cold_facts` for the
values that registers and stack slots can have."""
from __future__ import annotations

from collections import defaultdict

from symbols.cold_ahead import copied_bytes, is_copying
from symbols.cold_calls import MAX_ARGUMENTS, Calls
from symbols.cold_code import (
    REGISTERS, Block, ColdCode, Insn, Mem, is_string, written_registers,
)  # fmt: skip
from symbols.cold_facts import X87, State, Summary
from symbols.cold_stack import drop_below

_MAX_VISITS = 4  # of one block, each with other registers holding objects
_MAX_ROOM = 0x400  # bytes that one `sub esp` makes for arguments
_READ_ONLY = frozenset({"cmp", "test", "bt", "push"})
_WRITE_ONLY = frozenset({"mov", "movzx", "movsx", "lea", "pop", "bsf", "bsr"})


def _without_object(block: Block, check: int | None) -> int | None:
    """Where a block goes on if `ecx` is NULL, when it ends with the check for that at `check`: a callee gets
    nothing there. Where `ecx` is compared with anything else, both ways have what it had."""
    last = block.insns[-1]
    for insn in reversed(block.insns[:-1]) if last.name in ("je", "jne") else ():
        if insn.name in ("mov", "lea", "push", "pop") and insn.ops[0] != "ecx":
            continue  # these leave the flags as they are
        if insn.va == check:
            return last.ops[0] if last.name == "je" else last.va + last.size
        break
    return None


class Flow(Calls):
    """Runs over every path of a function, with `run`."""

    def run(self, code: ColdCode, fp: int = 0) -> Summary:
        """A `push ecx` can make room for a local that only some paths fill. What tells it holds for all of
        them, so with a new one the function is looked at again."""
        self._locals = frozenset()
        while True:
            self._used, self._addressed, self._followed = set(), set(), set()
            found = self._run_once(code, fp)
            new = self._used | {va for va in self._addressed if va not in self._followed}
            if not new:
                return found
            self._locals |= new

    def _run_once(self, code: ColdCode, fp: int) -> Summary:
        self.code, self.out, self._guessed = code, Summary(code.va), set()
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
            null = _without_object(block, self._check) if state.is_checked and len(block.after) > 1 else None
            for after in reversed(block.after):
                work.append((after, state.copy()))
                if after == null:
                    work[-1][1].regs["ecx"], work[-1][1].is_checked = ("K", 0), False
        return self.out

    def _block(self, block: Block, state: State) -> None:
        self.state, self._check = state, None  # where the last check of `ecx` for NULL is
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
            elif is_string(insn):
                self._string(insn)
            else:
                getattr(self, f"_do_{name}", self._other)(insn)

    # --- instructions -------------------------------------------------------------------------

    def _other(self, insn: Insn) -> None:
        """Two operands, the first is changed; a single one is changed too. `push` is apart."""
        name, ops = insn.name, insn.ops
        target, *sources = ops or (0,)
        for source in sources:
            self._value(source, name)
        if isinstance(target, int):
            return self._others_written(insn)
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
        self._others_written(insn)

    def _others_written(self, insn: Insn) -> None:
        """Forget what the registers had that an instruction changes without naming them."""
        named = REGISTERS.get(insn.ops[0], ("",))[0] if insn.ops else ""
        for register in written_registers(insn):
            if register != named:
                self._write(register, None, register == "eax")

    def _do_mov(self, insn: Insn) -> None:
        target, source = insn.ops
        state, is_followed = self.state, self.state.is_followed
        value = self._value(source)
        if source == "ecx" and isinstance(target, Mem) and value and value[:2] != ("P", "T"):
            state.is_followed = is_followed  # `(one = new One)->Run()`: to be stored only it was in `eax`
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

    def _do_xchg(self, insn: Insn) -> None:
        """Both operands are changed, each gets what the other one had."""
        for target, value in zip(insn.ops, [self._value(one) for one in reversed(insn.ops)]):
            if isinstance(target, Mem):
                self._store(target, value, self._kind("mov", target.size))
            else:
                self._write(target, value)

    def _do_xadd(self, insn: Insn) -> None:
        """The second operand gets what the first one had, the first one the sum."""
        target, other = insn.ops
        value = self._value(target, "xadd")
        self._value(other, "xadd")
        self._write(other, value)
        if isinstance(target, Mem):
            self._store(target, None, self._kind("xadd", target.size))
        else:
            self._write(target)

    def _do_cmpxchg(self, insn: Insn) -> None:
        """`eax` is compared with the first operand, and gets what that had."""
        self._read("eax")
        self._other(insn)

    def _do_cmpxchg8b(self, insn: Insn) -> None:
        for register in ("eax", "edx", "ebx", "ecx"):
            self._read(register)
        self._other(insn)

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
            self._clean_up(moved[1])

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
        """`xor r, r`, `and r, 0` and `or r, -1` set a register without using what it held. `or r, r` only
        asks whether it is 0."""
        target, source = insn.ops
        fixed = {"xor": target == source, "and": source == 0, "or": source == 0xFFFFFFFF}
        if isinstance(target, str) and fixed[insn.name]:
            self._write(target, ("K", 0xFFFFFFFF if insn.name == "or" else 0))
        elif insn.name == "and" and target == "eax" and source == 0xFF and self.state.eax[0] == "call":
            self._read("al")
            self._write("eax")
        elif target == source and isinstance(target, str):
            self._do_test(insn)
            if target == "eax":
                self.state.eax = ("w", 4)  # it can be the result
        else:
            self._other(insn)

    _do_xor = _do_and = _do_or = _constant

    def _do_test(self, insn: Insn) -> None:
        """Whether there is an object in `ecx` is asked before it is used, and is no use of it. To compare it
        with another one is, and does not take back that it was checked."""
        state, is_followed, is_check = self.state, self.state.is_followed, self._is_null_check(insn)
        if insn.name in ("test", "cmp"):
            self._other(insn)
        else:
            self._read(insn.ops[0])
        if is_check:
            state.is_followed, state.is_checked, self._check = is_followed, True, insn.va

    _do_cmp = _do_test

    def _is_null_check(self, insn: Insn) -> bool:
        """`test ecx, ecx` and the like, or `cmp` with 0, also with a register that is known to have it."""
        if insn.name != "cmp":
            return insn.ops == ("ecx", "ecx")
        other = [one for one in insn.ops if one != "ecx"]
        return len(other) == 1 and (
            other[0] == 0 or isinstance(other[0], str) and self.state.regs.get(other[0]) == ("K", 0)
        )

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
            value = ("R", value, is_beside, insn.va)
        state.sp -= 4
        state.stack[state.sp] = value
        if is_room or insn.va in self._locals:
            del state.stack[state.sp]  # as `sub esp` leaves it
        if not (value and value[0] == "E" or opening):
            state.pushes.append(state.sp)

    def _do_pop(self, insn: Insn) -> None:
        state = self.state
        value = None
        if state.sp is not None:
            value = state.stack.get(state.sp)
            state.sp += 4
            if insn.ops[0] == "ecx":
                self._clean_up(state.sp)
            drop_below(state, state.sp)
        if insn.ops[0] == "ecx" and value and value[0] == "S":
            value = None  # a clean-up: that was the place for the callee's result
        if value and value[0] == "R" and value[2]:
            value = None  # so is this
        if isinstance(insn.ops[0], str):
            self._write(insn.ops[0], value, on_purpose=False)

    def _do_pushal(self, _: Insn) -> None:
        """All registers are kept, up to `popal`. Where `esp` is in between nothing asks for."""
        self.state.regs["popal"] = ("all", dict(self.state.regs))

    def _do_popal(self, insn: Insn) -> None:
        regs = self.state.regs
        kept = regs.pop("popal", None)
        regs.update(kept[1] if kept else dict.fromkeys(written_registers(insn)))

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
        if operation == "lods":
            self._write(insn.ops[0])
        size = copied_bytes(insn, count[1] if count and count[0] == "K" else None) if is_copying(insn) else 0
        if is_copying(insn) and to and to[0] == "S":  # a `struct`, that can be an argument
            places = range(to[1] - to[1] % 4, to[1] + min(size, MAX_ARGUMENTS), 4) if size else range(0)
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
