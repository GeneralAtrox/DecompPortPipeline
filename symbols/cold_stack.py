"""Which of the dwords that a function pushed belong to which call, and what a callee takes off.

A `__cdecl` caller cleans up, often once for several calls: `f(a); g(b); add esp, 8`. Arguments lie
next to each other when a call is made, so what lies below those of an earlier call cannot be one for a
later call. Only a callee that takes none leaves what was pushed before it, as `f(a, g())` needs.

A `float` is not pushed but stored, by `fstp [esp]`: in a place that `push ecx` or `sub esp` made for it,
or in one that an earlier call has left. What that call left beyond the need is given back before, so
if more of its places lie above the one that is used again, they are for a call around it: `f(g(a), b)`.
And if new room is made next to places that seem left, they are not: the callee took none, `f(a, g())`.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator, Mapping, Sequence

from symbols.cold_code import Insn, Mem
from symbols.cold_facts import CallSite, State, Summary
from symbols.cold_places import Places

_STORES = frozenset({"mov", "fst", "fstp", "fist", "fistp"})


def takes_none(summaries: Mapping[int, Summary], pops: Mapping[int, int | None]) -> set[int]:
    """Functions without arguments on the stack: they are called somewhere with nothing pushed, or
    inside the arguments of a call that needs all that was, and never cleaned up after. A method would
    take its arguments off by itself. What reads arguments or takes them off has some."""
    sites: dict[int, list[CallSite]] = defaultdict(list)
    for summary in summaries.values():
        for site in summary.calls:
            sites[site.target].append(site)
    nested = {target for summary in summaries.values() for target in summary.nested}
    has_some = {va for va, one in summaries.items() if one.argument_bytes or pops.get(va)}
    methods = {va for va, one in summaries.items() if "ecx" in one.reads and pops.get(va) == 0}
    return (methods | {
        target for target, calls in sites.items()
        if target and (target in nested or any(not site.pushed and site.cleaned is None for site in calls))
        and not any(site.pushed and site.cleaned == 4 * site.pushed for site in calls)
    }) - has_some  # fmt: skip


class Stack(Places):
    """The part of `Flow` that knows the arguments of a call."""

    takes_none: frozenset[int] | set[int] = frozenset()  # from an earlier run

    def _gather_arguments(self, target: int) -> None:
        """Take back what was left open before a callee, if it lies where this one has its arguments.
        It was on top of the stack for the earlier callee too, so that one took nothing."""
        state = self.state
        if state.sp is None or not state.open:
            return
        end = state.sp + max(self.argument_bytes.get(target, 0), self.pops.get(target) or 0)
        needed = [one for one in state.open if one[0] < end]
        callees = {self.out.calls[call].target for _, _, call in needed}
        self.out.nested.update(callee for callee in callees if callee in self.pops)
        state.pushes = [at for at, _, _ in needed] + state.pushes
        state.open = [one for one in state.open if one[0] >= end]

    def _settle_arguments(self, target: int) -> None:
        """Behind a call that took nothing off the stack: what was pushed is not for the next one."""
        state = self.state
        if target in self.takes_none:
            return
        call = len(self.out.calls) - 1
        left = [(at, below, call) for below, at in enumerate(reversed(state.pushes))]
        state.open, state.pushes = state.open + left, []
        if self.argument_bytes.get(target):
            state.spent, state.open = state.spent + state.open, []

    def _written(self, places: range) -> None:
        """What an earlier call left is used again: that is an argument of the next call."""
        state = self.state
        left = state.open + state.spent
        again = [one for one in left if one[0] in places]
        if not again:
            return
        top, calls = max(again)[0], {call for _, _, call in again}
        for one in left:
            if one[0] > top and one[2] in calls:  # never was for that call, but for one around it
                site = self.out.calls[one[2]]
                site.pushed = min(site.pushed, one[1])
                again.append(one)
        state.pushes = sorted({*state.pushes, *(at for at, _, _ in again)}, reverse=True)
        state.open = [one for one in state.open if one not in again]
        state.spent = [one for one in state.spent if one not in again]

    def _note_room(self, size: int, later: Sequence[Insn]) -> None:
        """Room for arguments is about to be made at `esp`. What a call seems to have left there was not
        for it, unless the arguments use that too."""
        state = self.state
        last = next((call for at, _, call in state.open if at == state.sp), None)
        if last is None or self.out.calls[last].target not in self.pops:
            return
        for how, places in self._uses(later):
            if how == "call":
                break
            if how == "store" and size in places:
                return
        self.out.nested.add(self.out.calls[last].target)
        inner = [at for at, _, call in state.open if call == last]
        state.pushes = sorted({*state.pushes, *inner}, reverse=True)
        state.open = [one for one in state.open if one[2] != last]

    def _is_left(self, place: object) -> bool:
        """Whether an operand is a place that was pushed for a call."""
        state = self.state
        if not isinstance(place, Mem) or place.base != "esp" or place.index or state.sp is None:
            return False
        at = state.sp + place.disp
        return at in state.pushes or any(at == one[0] for one in state.open + state.spent)

    def _uses(self, later: Sequence[Insn]) -> Iterator[tuple[str, range]]:
        """What the rest of a block does with the stack, by offset from where `esp` is now. It ends where
        that is not known any more."""
        at = 0
        for insn in later:
            name, ops = insn.name, insn.ops
            if name == "call":
                yield "call", range(0)
                if self.pops.get(ops[0] if isinstance(ops[0], int) else 0) is None:
                    return
                at += self.pops[ops[0]]
                continue
            if name[0] == "j" or name in ("ret", "leave"):
                return
            for index, op in enumerate(ops):
                if isinstance(op, Mem) and op.base == "esp":
                    is_store = name in _STORES and index == 0 and op.index is None
                    how = "address" if name == "lea" else "store" if is_store else "load"
                    yield how, range(at + op.disp, at + op.disp + max(op.size, 1))
                elif op == "esp" and index:  # `lea` takes the address of a local, `mov` that of a copy
                    yield "copy", range(at, at + 1)
            if name in ("push", "pop"):
                at += 4 if name == "pop" else -4
            elif ops and ops[0] == "esp" and name not in ("cmp", "test"):
                if name not in ("add", "sub") or not isinstance(ops[1], int):
                    return
                step = ops[1] - (ops[1] >> 31 << 32)
                at += step if name == "add" else -step

    def _only_makes_room(self, later: Sequence[Insn]) -> bool:
        """Whether what a `push` stores is replaced before anything can use it."""
        for how, places in self._uses(later):
            if how == "call" or 0 in places:
                return how == "store"
        return False

    def _is_for_arguments(self, size: int, later: Sequence[Insn]) -> bool:
        """Whether room on the stack is filled for the next call. A local is read again, or passed by its
        address; `mov edx, esp` is how a `struct` is copied to be an argument."""
        empty, is_called = set(range(0, size, 4)), False
        for how, places in self._uses(later):
            if how == "call":
                if empty:
                    return False
                is_called = True
            elif how == "copy" and places.start == 0 and not is_called:
                empty.clear()
            elif places.start < size and places.stop > 0:
                if how != "store":
                    return False
                if is_called:
                    return True
                empty -= {at for at in empty if at in places}
        return is_called

    def _pops_unknown(self, later: Sequence[Insn]) -> int:
        """Bytes that a callee takes off which is not known, a pointer or an import. It is taken to have
        what was pushed, unless the rest of the block tells: where the function ends, `esp` is back at
        the return address, and a clean-up in between shows what was still there."""
        state = self.state
        likely = 4 * (len(state.pushes) + len(state.open))
        if state.sp is None:
            return likely
        there = likely + 4 * len(state.spent)
        more, guess = 0, likely  # bytes on top of that, as if this callee and others took nothing
        is_seen = False
        for insn in later:
            name, target = insn.name, insn.ops[0] if insn.ops else None
            if name == "ret":
                return min(max(more - state.sp, 0), likely)
            if name == "push":
                more += 4
            elif name == "call":
                if target in self.helpers:
                    break
                more -= isinstance(target, int) and self.pops.get(target) or 0
            elif name == "pop" or target == "esp" and name == "add" and isinstance(insn.ops[1], int):
                size = 4 if name == "pop" else insn.ops[1]
                more -= size - (size >> 31 << 32)
                if more < 0 and not is_seen and target in ("esp", "ecx"):
                    is_seen, guess = True, there + more if 0 < there + more <= likely else 0
            elif target == "esp" and name not in ("cmp", "test") or name == "leave":
                break
        return guess


def drop_below(state: State, sp: int) -> None:
    """Forget the pushes that are not on the stack any more."""
    state.pushes = [at for at in state.pushes if at >= sp]
    state.open = [one for one in state.open if one[0] >= sp]
    state.spent = [one for one in state.spent if one[0] >= sp]
