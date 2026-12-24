"""Which of the dwords that a function pushed belong to which call, and what a callee takes off.

A `__cdecl` caller cleans up, often once for several calls: `f(a); g(b); add esp, 8`. Arguments lie
next to each other when a call is made, so what lies below those of an earlier call cannot be one for a
later call. Only a callee that takes none leaves what was pushed before it, as `f(a, g())` needs.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence

from symbols.cold_code import Insn
from symbols.cold_facts import CallSite, State, Summary
from symbols.cold_places import Places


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
        self.out.nested.update(callee for _, callee in needed if callee)
        state.pushes = [at for at, _ in needed] + state.pushes
        state.open = [one for one in state.open if one[0] >= end]

    def _settle_arguments(self, target: int) -> None:
        """Behind a call that took nothing off the stack: what was pushed is not for the next one."""
        state = self.state
        if self.argument_bytes.get(target):
            state.spent += [at for at, _ in state.open] + state.pushes
            state.open, state.pushes = [], []
        elif target not in self.takes_none:
            state.open, state.pushes = state.open + [(at, target) for at in state.pushes], []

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
    state.spent = [at for at in state.spent if at >= sp]
