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

A `struct` is copied, by `mov edx, esp` and stores through that register, or by `rep movsd`; one with a
copy constructor is made in place, with that register in `ecx`. A local gets its address with `lea`, and
is there until the function ends.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator, Mapping, Sequence
from types import MappingProxyType

from symbols.cold_code import REGISTERS, Insn, Mem
from symbols.cold_facts import SAVED, CallSite, State, Summary
from symbols.cold_places import Places

_FLOAT_STORES = frozenset({"fst", "fstp", "fist", "fistp"})
_READERS = frozenset({"cmp", "test", "push"})  # their first operand stays what it is
_MAX_COPY = 0x400  # bytes of one `struct` that are looked at
_SCRATCH = ("eax", "ecx", "edx")  # what a callee may change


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
        self._give_back([one for one in self._reachable() if one[0] < end])

    def _reachable(self) -> list[tuple[int, int, int]]:
        """What is open and next to `esp`: behind what a callee did take, nothing is for a later call."""
        state = self.state
        end = min((at for at, _, _ in state.spent), default=None)
        return [one for one in state.open if end is None or one[0] < end]

    def _give_back(self, needed: Sequence[tuple[int, int, int]]) -> None:
        """These are arguments of the next call, so the earlier ones that they were open for took none."""
        state = self.state
        for at, below, call in needed:
            site = self.out.calls[call]
            site.pushed = min(site.pushed, below)
            if site.target in self.pops:
                self.out.nested.add(site.target)
        state.pushes = sorted({*state.pushes, *(at for at, _, _ in needed)}, reverse=True)
        state.open = [one for one in state.open if one not in needed]

    def _settle_arguments(self, target: int) -> None:
        """Behind a call that took nothing off the stack: what was pushed is not for the next one."""
        state = self.state
        if target in self.takes_none:
            return
        call = len(self.out.calls) - 1
        left = [(at, below, call) for below, at in enumerate(reversed(state.pushes))]
        state.pushes = []
        if self.argument_bytes.get(target):
            state.spent = state.spent + left
        else:
            state.open = state.open + left

    def _cleaned_behind(self, after: Sequence[Insn], function: int) -> int | None:
        """Bytes that the caller takes off right behind a call, None if it does so later. A result can go
        where the last argument was: `pop ecx; fstp [esp]` is the end of 8 bytes, not of 4."""
        state, cleaned = self.state, None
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
            elif later.name in ("mov", "test", "fstp") and not (
                later.name == "fstp" and self._is_left(later.ops[0])  # the next argument, no clean-up
            ):
                continue
            break
        if not cleaned or state.sp is None or self.pops.get(function):
            return cleaned
        end = cleaned
        for how, places in self._uses(after):
            if how == "call":
                break
            is_over = places.start >= cleaned and state.sp + places.start in state.pushes
            if is_over and how in ("store", "set"):
                end = max(end, places.stop)
        return end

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
        for how, places in self._uses(later):
            if how == "call":
                break
            if how in ("store", "set") and size in places:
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

    def _uses(
        self, later: Sequence[Insn], copies: Mapping[str, int] = MappingProxyType({})
    ) -> Iterator[tuple[str, range]]:
        """What the rest of a block does with the stack, by offset from where `esp` is now. It ends where
        that is not known any more. A plain `mov` to `[esp]` is a "set", as a push would do for an
        argument. A "store" is what no push can do: from the x87 stack, or through a copy of `esp`, that
        a register of `copies` has or gets."""
        at, pushed, copies = 0, [], dict(copies)
        numbers = {name: value[1] for name, value in self.state.regs.items() if value and value[0] == "K"}
        for insn in later:
            name, ops = insn.name, insn.ops
            if name == "call":
                own = copies.get("ecx", at)
                if own != at:
                    yield "escape", range(own, own + 1)
                yield "call", range(at, at)
                pops = self.pops.get(ops[0] if isinstance(ops[0], int) else 0)
                if pops is None and own <= at:
                    return
                at += own - at if pops is None else pops  # what a constructor gets lies below its object
                yield "free", range(at, at)
                for register in _SCRATCH:
                    copies.pop(register, None)
                    numbers.pop(register, None)
                continue
            if name[0] == "j" or name in ("ret", "leave"):
                return
            if is_copying(insn):
                to, size = copies.pop("edi", None), copied_bytes(insn, numbers.pop("ecx", None))
                if to is not None and size:
                    yield "store", range(to, to + size)
                    copies["edi"] = to + size
                continue
            for index, op in enumerate(ops):
                if isinstance(op, Mem) and (op.base == "esp" or op.base in copies):
                    start = op.disp + (at if op.base == "esp" else copies[op.base])
                    how = "address" if name == "lea" else "load"
                    if index == 0 and op.index is None and (name == "mov" or name in _FLOAT_STORES):
                        how = "set" if name == "mov" and op.base == "esp" else "store"
                    yield how, range(start, start + max(op.size, 1))
                elif op == "esp" and index:  # `lea` takes the address of a local, `mov` that of a copy
                    yield "copy", range(at, at + 1)
                elif op in copies and (index or name == "push"):
                    yield "escape", range(copies[op], copies[op] + 1)
            if name in ("push", "pop"):
                at += 4 if name == "pop" else -4
            elif ops and ops[0] == "esp" and name not in _READERS:
                if name not in ("add", "sub") or not isinstance(ops[1], int):
                    return
                step = ops[1] - (ops[1] >> 31 << 32)
                at += step if name == "add" else -step
                pushed.clear()
            if name == "push":
                pushed.append(ops[0] if isinstance(ops[0], int) else None)
            elif ops and isinstance(ops[0], str) and name not in _READERS:
                register = REGISTERS.get(ops[0], ("", 0))[0]
                copies.pop(register, None)
                numbers.pop(register, None)
                value = pushed.pop() if name == "pop" and pushed else ops[1] if name == "mov" else None
                if value == "esp":
                    copies[register] = at
                elif isinstance(value, int):
                    numbers[register] = value
            yield "free", range(at, at)

    def _only_makes_room(self, later: Sequence[Insn]) -> bool:
        """Whether what a `push` stores is replaced before anything can use it."""
        for how, places in self._uses(later):
            if how == "call" or how != "copy" and 0 in places:
                return how in ("store", "set")
        return False

    def _is_for_arguments(self, size: int, later: Sequence[Insn]) -> bool:
        """Whether room on the stack is filled for the next call. A local is read again, or passed by its
        address; `mov edx, esp` is how a `struct` is copied to be an argument."""
        empty, is_called, is_made = set(range(0, size, 4)), False, False
        for how, places in self._uses(later):
            if how == "call":
                if empty:
                    return False
                is_called = True
            elif how == "copy":
                if places.start == 0 and not is_called:
                    empty.clear()
                    is_made = True  # by a constructor or for a result, that may get the address
            elif how == "free" or how == "escape" and is_made:
                continue
            elif places.start < size and places.stop > 0:
                if how not in ("store", "set"):
                    return False
                if is_called:
                    return True
                empty -= {at for at in empty if at in places}
        return is_called

    def _opens_with_arguments(self, size: int, later: Sequence[Insn]) -> bool:
        """The same where a function begins, as most of them make room for their locals there. So it has
        to be filled as only arguments are, and to be gone once the call is over."""
        empty, is_called, is_copied = set(range(0, size, 4)), False, False
        saved = {name for name in SAVED if self.state.regs.get(name) == ("E", name)}
        for insn in later:
            if insn.name == "call":
                break
            if insn.name == "push" and insn.ops[0] in saved:
                return False  # registers are kept below the locals
            saved.difference_update(insn.ops[:1])
        for how, places in self._uses(later):
            if how == "call":
                if empty:
                    return False
                is_called = True
            elif how == "free":
                if is_called and places.start >= size:
                    return True
            elif how == "copy":
                is_copied |= places.start == 0 and not is_called
            elif how == "escape" and is_copied:
                empty.clear()  # a constructor fills it, or a callee with its result
            elif places.start < size and places.stop > 0:
                if how != "store":
                    return False
                empty -= {at for at in empty if at in places}
        return is_called and (is_copied or self._is_taken_off(size))

    def _to_the_end(self) -> Iterator[Insn]:
        """The rest of the block, and one way from there to where the function ends."""
        block, index = self._after
        yield from block.insns[index:]
        seen = {block.va}
        while at := next((at for at in block.after if at not in seen), None):
            seen.add(at)
            block = self.code.blocks[at]
            yield from block.insns

    def _is_taken_off(self, size: int) -> bool:
        """Whether a callee that is not known, a pointer or an import, took off the room that is made now:
        up to the end of the function, only what lay there before is."""
        there, more, pushed, unsure, is_called = -(self.state.sp or 0), 0, 0, 0, False
        for insn in self._to_the_end():
            name, target = insn.name, insn.ops[0] if insn.ops else None
            if name == "ret":
                return is_called and more <= there and more + unsure < there + size
            if name == "call":
                pops = self.pops.get(target) if isinstance(target, int) else None
                more += pops or 0 if is_called else 0
                if pops is None:  # it may take off all that was pushed since then, or nothing
                    is_called, unsure = True, pushed
            elif is_called and name in ("push", "pop"):
                more += 4 if name == "pop" else -4
                pushed += 4 if name == "push" else 0
            elif target == "esp" and name not in _READERS or name == "leave":
                if name not in ("add", "sub") or not isinstance(insn.ops[1], int):
                    return False
                step = insn.ops[1] - (insn.ops[1] >> 31 << 32)
                more += (step if name == "add" else -step) if is_called else 0
        return False

    def _pops_unknown(self, later: Sequence[Insn]) -> int:
        """Bytes that a callee takes off which is not known, a pointer or an import. It is taken to have
        what was pushed, unless the rest of the block tells: where the function ends, `esp` is back at
        the return address, and a clean-up in between shows what was still there."""
        state = self.state
        own = state.regs.get("ecx")
        if own and own[0] == "S" and own[1] in state.pushes and own[1] not in state.stack:
            return own[1] - state.sp  # a constructor of an argument: what it gets lies below the object
        likely = 4 * (len(state.pushes) + len(self._reachable()))
        if state.sp is None:
            return likely
        there = 4 * (len(state.pushes) + len(state.open) + len(state.spent))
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


def is_copying(insn: Insn) -> bool:
    """`movsd` and the like, that write to where `edi` points. One of SSE2 has the same name."""
    operation = insn.name.split()[-1]
    return operation[:4] in ("movs", "stos") and bool(insn.ops) and (
        isinstance(insn.ops[0], Mem) and insn.ops[0].base == "edi"
        and (operation[0] == "s" or isinstance(insn.ops[1], Mem))
    )


def copied_bytes(insn: Insn, count: int | None) -> int:
    """How much such an instruction writes, with `count` in `ecx` if that is known. 0: not known."""
    return insn.ops[0].size * (count or 0 if " " in insn.name else 1)
