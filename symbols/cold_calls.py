"""What a call or a jump out of an x86-32 function passes on, and what the function returns.

The part of `cold_flow` that ends a block, or needs a callee's facts.
"""
from __future__ import annotations

from symbols.cold_code import Insn, Mem
from symbols.cold_facts import LEFT, CallSite, plain
from symbols.cold_guess import Guess
from symbols.cold_stack import drop_below

_MAX_ALLOCATION = 0x100000
MAX_ARGUMENTS = 0x400  # bytes that are looked through for one call


class Calls(Guess):
    """The part of `Flow` that follows calls and returns."""

    _fp_base: int  # depth of the x87 stack that the function starts with

    def _call(self, insn: Insn, after: list[Insn]) -> None:
        state, out, operand = self.state, self.out, insn.ops[0]
        self._note_virtual(operand)
        if isinstance(operand, str):
            operand, value = self._at_slot(operand), self._read(operand)
            if isinstance(operand, str) and value and value[0] == "F":
                out.pointers.add(value[1:])
        target = operand if isinstance(operand, int) else 0
        if isinstance(operand, Mem):
            place = self._address(operand)
            target = place[1] if place and place[0] == "K" else 0  # an import, by its slot
            self._touch(place, "p4")
        if target in self.helpers:
            return self._frame_helper(self.helpers[target])
        function = self._function(operand)
        target = function or target
        made, cleaned = self._new_object(function), self._cleaned_behind(after, operand)
        self._gather_arguments(function, cleaned, after, operand)
        pops, is_guess = self._taken_by(operand), False
        if pops is None:
            pops, is_guess = 0 if cleaned is not None else self._pops_unknown(after, operand), True
        is_free = function in self.takes_none or not pops and cleaned is None and made is None and (
            (is_guess or not isinstance(operand, int) and self.argument_bytes.get(function) == 0)
            and self._is_result_passed(after)
        )
        pushed = 0 if is_free else len(state.pushes)
        if cleaned and not pops:  # what is behind the clean-up for this one is for a call around it
            pushed = min(pushed, cleaned // 4)
        if made is not None:
            pushed = (made.start - state.sp) // 4
        out.calls.append(self._site(insn.va, target, pushed, cleaned))
        if is_guess and pops:
            for call in out.calls[-1].waiting:
                out.calls[call].left = None
        self._pass_on(target)
        if is_guess and state.sp is not None:
            self._guessed.update(call for at, _, call in state.open if at < state.sp + pops)
        top = state.stack.get(state.sp) if pushed else None
        if top is None and not pushed and "ecx" in state.fresh:
            top = state.regs.get("ecx")
        if state.sp is not None:
            size = pops or (0 if is_free else self._size_on_stack(target, cleaned))
            for at in range(state.sp, state.sp + min(max(size, cleaned or 0), MAX_ARGUMENTS), 4):
                value = state.stack.get(at)
                self._note_entry(value)
                if target and at < state.sp + size:
                    out.passed.add((target, at - state.sp + 4, plain(value)))
            if not pops and cleaned is None:  # nothing tells yet which of these are for this callee
                out.may_read |= any(one and one[0] == "R" for one in map(state.stack.get, state.pushes))
            state.sp += pops
            drop_below(state, state.sp)
        if made is not None:
            if not pops and cleaned is None:
                self._settle_arguments(function, made.start)
            self._made(made, after)
        elif not pops and cleaned is None:  # one `add esp` comes later, for several calls
            if not is_free:
                self._settle_arguments(function)
        elif not pops and 0 < cleaned < 4 * len(state.pushes):  # the rest is for a call around this one
            self._give_back(self._reachable())
        given = state.regs.get("ecx")
        state.regs["ecx"], state.regs["edx"] = LEFT, None
        state.regs["eax"] = given if target in self.returns_this else ("C", function) if function else None
        if target not in self.returns_this and (
            top and top[0] == "K" and 4 <= top[1] < _MAX_ALLOCATION
        ):
            out.allocations[insn.va] = (top[1], target)
            state.regs["eax"] = ("P", ("N", insn.va), 0)
        state.fresh.clear()
        state.eax, state.fp_call = ("call", target), target
        state.fp = max(state.fp + self.fp_change.get(target, 0), 0)

    def _site(self, va: int, target: int, pushed: int = 0, cleaned: int | None = None) -> CallSite:
        state = self.state
        idle = "ecx" not in state.fresh and state.regs.get("ecx") == ("P", "T", 0)
        left = state.open + state.spent
        waiting = tuple(sorted({call for _, _, call in left}))
        if cleaned and cleaned < 4 * (pushed + len(left)):
            is_theirs = cleaned == 4 * len(left) != 4 * pushed  # and this callee took its own
            for call in waiting:
                if self.out.calls[call].left is not None:  # else a callee that was guessed took it
                    self.out.calls[call].left = {at for at, _, one in left if one == call} if is_theirs else None
        return CallSite(
            va, target, frozenset(state.fresh), pushed, cleaned, idle, state.fp > 0, self._held(),
            waiting, 4 * len(left),
        )  # fmt: skip

    @staticmethod
    def _is_result_passed(after: list[Insn]) -> bool:
        """Whether what a callee returns is an argument of the next one: `f(g(), a)`. If that callee takes
        nothing off, through a pointer that nobody cleans up behind, what lies there is for `f` as well."""
        for insn in after:
            if insn.name == "push" and insn.ops[0] == "eax":
                return True
            if insn.name in ("call", "ret") or insn.name[0] == "j" or insn.ops[:1] == ("eax",):
                return False
        return False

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
        held = self.state.regs.get("ecx")
        if held and held[0] == "R" and "ecx" in self.state.fresh:
            self._followed.add(held[3])
        value = plain(held)
        if value and value[0] == "A":
            self.out.builds.add((value[1], target))
        if value and value[0] == "S":
            self.out.locals.add((value[1], target))
        if value and value[0] == "P":
            self.out.events.setdefault(("call", value[1], value[2], target))
            if value[1:] == ("T", 0):
                self.out.forwards["ecx"].add(target)
        elif value and value[0] == "K" and self.is_data(value[1]):
            self.out.events.setdefault(("call", value, 0, target))
        elif value and value[0] == "F" and ("ecx" in self.state.fresh or self.state.is_checked):
            if target:
                self.out.receivers.add((*value[1:], target))
            elif "ecx" in self.state.fresh:  # what is only checked can be a number, next to any call
                self.out.pointers.add(value[1:])
        if self.state.regs.get("edx") == ("P", "D", 0):
            self.out.forwards["edx"].add(target)

    def _jump(self, insn: Insn) -> None:
        operand = insn.ops[0] if insn.ops else None
        if operand in self.code.tails:
            self.out.jumps.append(self._site(insn.va, operand))
            self._pass_on(operand)
            self.out.returns_of.add(operand)
            this = self.state.regs.get("ecx")
            self.out.gives_back.add(this if operand in self.returns_this and this else ("C", operand))
        elif isinstance(operand, Mem):
            self._address(operand)

    def _return(self) -> None:
        state, out = self.state, self.out
        out.fp_change = state.fp - self._fp_base
        # Not optimised, `eax` often still has the address that the last store went to.
        is_result = not self.is_unoptimised or state.eax == ("w", 4)
        result = state.regs.get("eax")
        out.returns_this |= is_result and result == ("P", "T", 0)
        if result and result[0] in "PKFC":
            out.gives_back.add(result)
        if state.fp > self._fp_base:
            out.returns.add("fp")
        elif state.eax[0] == "call":
            out.returns_of.add(state.eax[1])
        elif state.eax[0] == "w":
            out.returns.add({4: "eax", 2: "ax", 1: "al"}[state.eax[1]])
        else:
            out.returns.add("junk")
