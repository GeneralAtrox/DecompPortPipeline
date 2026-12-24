"""Which of the dwords that a function pushed belong to which call, and what a callee takes off.

A `__cdecl` caller cleans up, often once for several calls: `f(a); g(b); add esp, 8`. Arguments lie
next to each other when a call is made, so what lies below those of an earlier call cannot be one for a
later call. Only a callee that takes none leaves what was pushed before it, as `f(a, g())` needs.

A `float` is not pushed but stored, by `fstp [esp]`: in a place that `push ecx` or `sub esp` made for it,
or in one that an earlier call has left. What that call left beyond the need is given back before, so
if more of its places lie above the one that is used again, they are for a call around it: `f(g(a), b)`.
And if new room is made next to places that seem left, they are not: the callee took none, `f(a, g())`.
Arguments with a call in them begin on a clean stack, Visual C++ takes off before what is left there. So
a call that proves to be inside another one has only places for that one above it, `f(g(a), h(), b)`.

An object that a constructor makes where it is passed can lie there too, or one that a callee returns.
Nothing but that call writes to it, so `cold_ahead` tells how many of the places are used again.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Mapping, Sequence

from symbols.cold_ahead import Ahead
from symbols.cold_code import Insn, Mem
from symbols.cold_facts import LEFT, CallSite, State, Summary

_MAX_COPY = 0x400  # bytes of one `struct` that are looked at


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


def leaves_all(summaries: Mapping[int, Summary], pops: Mapping[int, int | None]) -> set[int]:
    """Imports and other pointers, by their slots, and what jumps to one, behind which most callers clean up
    what they pushed, for each call or for several at once: such a callee leaves its arguments there. One
    caller alone tells little, as that can be for an earlier call too."""
    every = [site for summary in summaries.values() for site in summary.calls]
    has_some = {va for va, one in summaries.items() if one.argument_bytes}
    has_some |= {site.target for site in every if site.pushed and site.cleaned == 4 * site.pushed}
    known = {va for va in has_some if pops.get(va) == 0} | {
        site.target for site in every
        if pops.get(site.target) is None and site.pushed and site.cleaned == 4 * site.pushed and not site.waiting
    }  # fmt: skip
    sites: dict[int, list[bool]] = defaultdict(list)
    for summary in summaries.values():
        for site, has_left in zip(summary.calls, _have_left(summary.calls, known)):
            if site.target and pops.get(site.target) is None and (site.pushed or site.cleaned):
                sites[site.target].append(has_left)
    return {target for target, answers in sites.items() if 2 * sum(answers) >= len(answers)}


def _have_left(calls: Sequence[CallSite], known: Collection[int]) -> list[bool]:
    """Whether each callee has left all its arguments, as far as the clean-ups show. One takes off all that
    waits for it, so `f(a); g(b); add esp, 4` is for `f` alone if that is `known` to leave its argument."""
    found = [site.cleaned == 4 * site.pushed or 0 < len(site.left or ()) == site.pushed for site in calls]
    for index, site in enumerate(calls):
        if site.rest and site.cleaned == site.rest + 4 * site.pushed:
            found[index] = all(calls[at].left is not None for at in site.waiting)
        elif site.rest and site.cleaned == site.rest and (
            site.cleaned != 4 * site.pushed or all(calls[at].target in known for at in site.waiting)
        ):
            found[index] = False
    return found


class Stack(Ahead):
    """The part of `Flow` that knows the arguments of a call."""

    takes_none: frozenset[int] | set[int] = frozenset()  # from an earlier run
    _guessed: set[int]  # calls before one that took off what lay on top for them, as far as that is known

    def _gather_arguments(self, target: int, cleaned: int | None, after: Sequence[Insn], callee: object) -> None:
        """Take back what was left open before a callee, if it lies where this one has its arguments.
        It was on top of the stack for the earlier callee too, so that one took nothing."""
        state = self.state
        self._gather_rest(cleaned, after, callee)
        if state.sp is None or not state.open:
            return
        end = state.sp + max(self.argument_bytes.get(target, 0), self._taken_by(callee) or 0)
        self._give_back([one for one in self._reachable() if one[0] < end])

    def _left_over(self) -> list[tuple[int, int, int]]:
        """Where only a part of what an earlier call seems to have left was taken off, the rest next to what
        was pushed since then."""
        state, found = self.state, []
        at = None if state.sp is None else state.sp + 4 * len(state.pushes)
        for one in sorted(state.open + state.spent):
            if one[0] != at or not one[1]:
                break
            found.append(one)
            at += 4
        return found

    def _gather_rest(self, cleaned: int | None, after: Sequence[Insn], callee: object) -> None:
        """What is left over is for this call: `f(b, g(a), c)`. How much of it, its callee tells or the
        clean-up. If that comes later it is all, as an inner call has its own one before the outer call."""
        state, left, taken = self.state, self._left_over(), self._taken_by(callee)
        size = taken or cleaned
        if not left or not size and not state.pushes:
            return
        if not size:
            size = 4 * (len(state.pushes) + len(left)) if taken == 0 else self._pops_unknown(after, callee)
        self._give_back([one for one in left if one[0] < state.sp + size])

    def _reachable(self) -> list[tuple[int, int, int]]:
        """What is open and next to `esp`: behind what a callee did take, nothing is for a later call."""
        state = self.state
        end = min((at for at, _, _ in state.spent), default=None)
        return [one for one in state.open if end is None or one[0] < end]

    def _give_back(self, needed: Sequence[tuple[int, int, int]]) -> None:
        """These are arguments of the next call, so the earlier ones that they were open for took none, or
        only what was below."""
        state = self.state
        for at, below, call in needed:
            site = self.out.calls[call]
            site.pushed = min(site.pushed, below)
            if (not below or call in self._guessed) and site.target in self.pops:
                self.out.nested.add(site.target)
        state.pushes = sorted({*state.pushes, *(at for at, _, _ in needed)}, reverse=True)
        state.open = [one for one in state.open if one not in needed]
        state.spent = [one for one in state.spent if one not in needed]

    def _settle_arguments(self, target: int, end: int | None = None) -> None:
        """Behind a call that took nothing off the stack: what was pushed is not for the next one, up to
        an object at `end` that it returned."""
        state = self.state
        if target in self.takes_none:
            return
        call = len(self.out.calls) - 1
        own = [at for at in state.pushes if end is None or at < end]
        left = [(at, below, call) for below, at in enumerate(reversed(own))]
        state.pushes = [at for at in state.pushes if at not in own]
        if self.argument_bytes.get(target):
            state.spent = state.spent + left
        else:
            state.open = state.open + left

    def _clean_up(self, sp: int) -> None:
        """The caller moves `esp` up to there. What earlier callees have left below is taken off for them."""
        for at, _, call in self.state.open + self.state.spent:
            if at < sp and self.out.calls[call].left is not None:
                self.out.calls[call].left.add(at)
        drop_below(self.state, sp)

    def _cleaned_behind(self, after: Sequence[Insn], callee: object) -> int | None:
        """Bytes that the caller takes off right behind a call, None if it does so later. A result can go
        where the last argument was: `pop ecx; fstp [esp]` is the end of 8 bytes, not of 4."""
        state, cleaned, is_apart, loaded = self.state, None, False, self._loaded()
        for index, later in enumerate(after):
            if index > 2 and not (cleaned and later.name == "pop" and cleaned < 4 * len(state.pushes)):
                break
            if later.name == "add" and later.ops[0] == "esp":
                by = later.ops[1]
                if isinstance(by, int) and by < 0x80000000:  # below 0 it makes room, for the next call
                    cleaned = by
            elif later.name == "pop" and later.ops[0] == "ecx":
                cleaned = (cleaned or 0) + 4
                continue
            elif self._step(later, loaded) == 0 and later.name[0] != "j" and not (
                later.name == "fstp" and self._is_left(later.ops[0])  # the next argument, no clean-up
            ):
                is_apart |= later.name not in ("mov", "test", "fstp")
                continue
            break
        if is_apart and (cleaned or 0) > 4 * len(state.pushes):
            return None  # it is for several calls, and says nothing of the last one
        if not cleaned or state.sp is None or self._taken_by(callee):
            return cleaned
        end, uses, there = cleaned, self._uses(after), {at - state.sp for at in state.pushes}
        for how, places in uses:
            if how == "call":
                break
            is_over = places.start >= cleaned and places.start in there
            if is_over and how == "made":
                return max(end, self._object_places(uses, places, True, there).stop)
            if is_over and how in ("store", "set"):
                end = max(end, places.stop)
        return end

    def _new_object(self, function: int) -> range | None:
        """Where the object lies that is about to be made among the arguments, if one is, as far as the
        callee is seen to use it. A constructor has its address in `ecx`, one that returns it as the first
        argument, and nothing has been stored there."""
        state = self.state
        if state.sp is None:
            return None
        left = {at for at, _, _ in state.open + state.spent} | self._room()
        for own, sizes, least in (
            (state.regs.get("ecx"), self.object_bytes, state.sp),
            (state.stack.get(state.sp), self.result_bytes, state.sp + 4),
        ):
            if own and own[0] == "S" and own[1] >= least and own[1] in left:
                return range(own[1], own[1] + max(sizes.get(function, 0), 1))
        return None

    def _room(self) -> set[int]:
        """The places among the arguments that have no value yet. What a callee left in `ecx` is none."""
        return {at for at in self.state.pushes if self.state.stack.get(at, LEFT) == LEFT}

    def _made(self, made: range, after: Sequence[Insn]) -> None:
        """An object was made there. Where an earlier call left that place, or the one behind the new
        room, it is used again, with as many of the next ones as the object needs."""
        state, sp, own = self.state, self.state.sp, made.start
        free = {at for at, _, _ in state.open + state.spent} | self._room()
        made = range(own - sp, made.stop - sp)
        places = self._object_places(self._uses(after), made, False, {at - sp for at in free})
        for at in places:
            value = state.stack.pop(sp + at, None)
            if at >= made.stop:
                self._note_entry(value)  # not seen to be of the object: it can be the next argument
        self._written(range(own, sp + places.stop, 4))

    def _written(self, places: range) -> None:
        """What an earlier call left is used again: that is an argument of the next call."""
        state = self.state
        left = state.open + state.spent
        if not any(one[0] in places for one in left):
            return
        used = {*places, *self._stored_soon()}  # a `struct` is copied from its first field on
        again = [one for one in left if one[0] in used]
        top, calls, count = max(again)[0], {call for _, _, call in again}, len(again)
        for one in left:
            if one[0] > top and one[2] in calls:  # never was for that call, but for one around it
                site = self.out.calls[one[2]]
                site.pushed = min(site.pushed, one[1])
                again.append(one)
        state.pushes = sorted({*state.pushes, *(at for at, _, _ in again)}, reverse=True)
        state.open = [one for one in state.open if one not in again]
        state.spent = [one for one in state.spent if one not in again]
        if len(again) > count:  # there is a call around it, and all that lies above is for that one
            self._give_back([one for one in self._reachable() if one[0] > top])

    def _stored_soon(self) -> set[int]:
        """The other dwords of the frame that get a value before the next call."""
        state, found = self.state, set()
        if state.sp is None:
            return found
        copies = {name: at[1] - state.sp for name, at in state.regs.items() if at and at[0] == "S"}
        for how, places in self._uses(self._later(), copies):
            if how == "call":
                break
            if how in ("store", "set"):
                found.update(state.sp + at - at % 4 for at in places[:_MAX_COPY])
        return found

    def _note_room(self, size: int, later: Sequence[Insn]) -> None:
        """Room for arguments is about to be made at `esp`. What a call seems to have left there was not
        for it, unless the arguments use that too."""
        state = self.state
        last = next((call for at, _, call in state.open if at == state.sp), None)
        if last is None or self.out.calls[last].target not in self.pops:
            return
        uses = self._uses(later, room=size)
        for how, places in uses:
            if how == "call":
                break
            if how in ("store", "set", "made") and size in places:
                return
            if how == "made" and places.start <= 0 and places.stop < size:  # not seen whole
                if (self._object_end(uses, places.start, True) or 0) > size:
                    return
                break
        self._give_back([one for one in state.open if one[2] == last])

    def _is_left(self, place: object) -> bool:
        """Whether an operand is a place that was pushed for a call."""
        state = self.state
        if not isinstance(place, Mem) or place.base != "esp" or place.index or state.sp is None:
            return False
        at = state.sp + place.disp
        return at in state.pushes or any(at == one[0] for one in state.open + state.spent)

    def _pops_unknown(self, later: Sequence[Insn], callee: object = None) -> int:
        """Bytes that a callee takes off which is not known: see `cold_guess`."""
        raise NotImplementedError


def drop_below(state: State, sp: int) -> None:
    """Forget the pushes that are not on the stack any more."""
    state.pushes = [at for at in state.pushes if at >= sp]
    state.open = [one for one in state.open if one[0] >= sp]
    state.spent = [one for one in state.spent if one[0] >= sp]
