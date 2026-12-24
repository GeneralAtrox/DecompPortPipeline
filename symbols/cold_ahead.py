"""What the rest of a function does with its stack: whether room that is made there is for arguments of
the next call, for a local, or for an object that a constructor makes where it is passed.

A `struct` is copied, by `mov edx, esp` and stores through that register, or by `rep movsd`; one with a
constructor is made in place, with that register in `ecx`, or by a callee that returns it, with that
address as its first argument. A local gets its address with `lea`, and is there until the function ends.
"""
from __future__ import annotations

from collections.abc import Container, Iterator, Mapping, Sequence
from types import MappingProxyType

from symbols.cold_code import REGISTERS, Block, ColdCode, Insn, Mem
from symbols.cold_facts import LEFT, SAVED
from symbols.cold_places import Places

_FLOAT_STORES = frozenset({"fst", "fstp", "fist", "fistp"})
_READERS = frozenset({"cmp", "test", "push"})  # their first operand stays what it is
_SCRATCH = ("eax", "ecx", "edx")  # what a callee may change


class Ahead(Places):
    """The part of `Flow` that looks ahead."""

    object_bytes: Mapping[int, int] = MappingProxyType({})  # `cold_facts.object_bytes`, of an earlier run
    result_bytes: Mapping[int, int] = MappingProxyType({})  # `cold_facts.result_bytes`, of the same
    code: ColdCode
    _after: tuple[Block, int]  # where the next instruction is

    def _uses(
        self, later: Sequence[Insn], copies: Mapping[str, int] = MappingProxyType({}), room: int = 0
    ) -> Iterator[tuple[str, range]]:
        """What the rest of a block does with the stack, by offset from where `esp` is now. It ends where
        that is not known any more. A plain `mov` to `[esp]` is a "set", as a push would do for an
        argument. A "store" is what no push can do: from the x87 stack, or through a copy of `esp`, that
        a register of `copies` has or gets. "made" is an object whose constructor gets such a copy, or
        that a callee returns there: as much of it as that one is known to use. A place that has a value
        is no new object. An "inner" call is for what the constructor gets: a register keeps the copy.
        `room` is what the instruction before `later` is about to make."""
        at, pushed, copies, filled = 0, [], dict(copies), set()
        given: int | None = None  # the copy that was pushed last, as a callee gets it for its result
        numbers = {name: value[1] for name, value in self.state.regs.items() if value and value[0] == "K"}
        frame = self._frame(room)
        for index, insn in enumerate(later):
            name, ops = insn.name, insn.ops
            if name == "call":
                function, own = ops[0] if isinstance(ops[0], int) else 0, copies.get("ecx")
                pops, sizes = self.pops.get(function), self.object_bytes
                if own is None or own in filled:  # a `struct` was copied there with this register
                    own, sizes = given if given not in filled else None, self.result_bytes
                is_inner = own is None and any(
                    copies.get(one) not in (None, *filled) and _is_for_object(one, later[index + 1:])
                    for one in SAVED
                )  # fmt: skip
                if own is not None:
                    yield "made", range(own, own + max(sizes.get(function, 0), 1))
                yield "inner" if is_inner else "call", range(at or 0, at or 0)
                if own is not None and (at is None or pops is None):
                    if at is not None and own < at:
                        return
                    at = own  # what a constructor gets lies below its object
                elif at is not None and pops is not None:
                    at += pops
                elif is_inner:
                    at = None  # until the object is made
                else:
                    return
                given = None
                if not is_inner:
                    filled.clear()
                if at is not None:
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
                    filled.add(to)
                    yield "store", range(to, to + size)
                    copies["edi"] = to + size
                continue
            for place, op in enumerate(ops):
                if at is None and (op == "esp" or getattr(op, "base", None) == "esp"):
                    continue
                if isinstance(op, Mem) and (
                    op.base == "esp" or op.base in copies or op.base == "ebp" and frame is not None
                ):
                    start = op.disp + (at if op.base == "esp" else copies.get(op.base, frame))
                    how = "address" if name == "lea" else "load"
                    if place == 0 and op.index is None and (name == "mov" or name in _FLOAT_STORES):
                        how = "store" if name != "mov" or op.base in copies else "set"
                        filled.add(start)
                    yield how, range(start, start + max(op.size, 1))
                elif op == "esp" and (place or name == "push"):
                    yield "copy", range(at, at + 1)  # `lea` takes the address of a local, not `mov`
                elif op in copies and place and not (name == "mov" and isinstance(ops[0], str)):
                    yield "escape", range(copies[op], copies[op] + 1)
            if name in ("push", "pop"):
                if given is not None:
                    yield "escape", range(given, given + 1)  # it is a pointer to something else
                given = None if name == "pop" else at if ops[0] == "esp" else copies.get(ops[0])
                if at is not None:
                    at += 4 if name == "pop" else -4
            elif ops and ops[0] == "esp" and name not in _READERS:
                if name not in ("add", "sub") or not isinstance(ops[1], int):
                    return
                step = ops[1] - (ops[1] >> 31 << 32)
                if at is not None:
                    at += step if name == "add" else -step
                pushed.clear()
            if name == "push":
                pushed.append(ops[0] if isinstance(ops[0], int) else None)
            elif ops and isinstance(ops[0], str) and name not in _READERS:
                register = REGISTERS.get(ops[0], ("", 0))[0]
                copies.pop(register, None)
                numbers.pop(register, None)
                frame = None if register == "ebp" else frame
                value = pushed.pop() if name == "pop" and pushed else ops[1] if name == "mov" else None
                if value == "esp" and at is not None:
                    copies[register] = at
                elif isinstance(value, str) and value in copies:
                    copies[register] = copies[value]
                elif isinstance(value, int):
                    numbers[register] = value
            if at is not None:
                yield "free", range(at, at)

    def _frame(self, room: int = 0) -> int | None:
        """Where `ebp` points to, if it is there for the frame, from where `esp` is behind that room."""
        base, sp = self.state.regs.get("ebp"), self.state.sp
        return base[1] - sp + room if base and base[0] == "S" and sp is not None else None

    def _object_end(self, uses: Iterator[tuple[str, range]], start: int, is_making: bool) -> int | None:
        """Where the object ends that is made at `start`, as the rest shows: what the callee that gets it
        leaves is taken off, or used again. `is_making` says that its constructor is the next call."""
        end, is_over = 0, False
        for how, places in uses:
            if how == "call":
                if end:
                    break
                is_over, is_making = is_over or not is_making, False
            elif how == "made":
                is_making = True
                if end and places.start >= start:
                    end = max(end, places.stop, places.start + 4)
            elif is_over and places.start >= start and (how in ("store", "set") or (
                how == "free" and places.start > start
            )):
                end = max(end, places.stop)
        return end or None

    def _object_places(
        self, uses: Iterator[tuple[str, range]], made: range, is_making: bool, there: Container[int]
    ) -> range:
        """The dwords of an object among those that are `there`. Visual C++ takes off what is left beyond
        the need before it makes one, so without another sign it has all of them."""
        end, stop = self._object_end(uses, made.start, is_making), made.start
        while stop in there and (end is None or stop < max(end, made.stop)):
            stop += 4
        return range(made.start, stop, 4)

    def _can_make_room(self, source: object) -> bool:
        """Whether a `push` of it can be there for the room alone, and not to keep a caller's register."""
        return isinstance(source, str) and self.state.regs.get(source) != ("E", source)

    def _has_object(self, later: Sequence[Insn]) -> bool:
        return any(how == "made" for how, _ in self._uses(later, room=4))

    def _is_beside_object(self, later: Sequence[Insn]) -> bool:
        """Whether an object is made right below what a `push` stores, that is not seen to reach up to
        there. Visual C++ makes room for eight bytes with two `push ecx`, for more with `sub esp`, so
        that can be the rest of the object as well as the next argument."""
        for how, places in self._uses(later, room=4):
            if how == "made":
                return places.start == -4
            if how == "call" or how != "copy" and 0 in places:
                break
        return False

    def _only_makes_room(self, later: Sequence[Insn], is_local: bool = False) -> bool:
        """Whether what a `push` stores is replaced before anything can use it: by a value, or by an
        object that is made there. One that is a local gets its address with `lea`."""
        is_unused, is_called = self.state.regs.get("ecx") == LEFT, False
        for how, places in self._uses(later, room=4):
            if how == "made" and places.start < 0 and is_unused:
                return True  # one of several `push ecx`, for an object of which not all is seen
            if how == "call" and is_local and places.start < 0:
                is_called = True  # it has something else on top: another local gets its value first
            elif how == "call" or how != "copy" and 0 in places:
                return not is_called and how in ("store", "set", "made") or is_local and how == "address"
        return False

    def _is_for_arguments(self, size: int, later: Sequence[Insn]) -> bool:
        """Whether room on the stack is filled for the next call. A local is read again, or passed by its
        address; `mov edx, esp` is how a `struct` is copied to be an argument."""
        empty, is_called, is_made = set(range(0, size, 4)), False, False
        for how, places in self._uses(later, room=size):
            if how == "call":
                if empty:
                    return False
                is_called = True
            elif how == "copy":
                if places.start == 0 and not is_called:
                    empty.clear()
                    is_made = True  # by a constructor or for a result, that may get the address
            elif how == "free" or how in ("escape", "made") and is_made:
                continue
            elif places.start < size and places.stop > 0:
                if how not in ("store", "set", "made"):
                    return False
                if is_called:
                    return True
                empty -= {at for at in empty if at in places}
        return is_called

    def _opens_with_arguments(self, size: int, later: Sequence[Insn]) -> bool:
        """The same where a function begins, as most of them make room for their locals there. So it has
        to be filled as only arguments are, and to be gone once the call is over."""
        empty, is_called, is_copied, is_making = set(range(0, size, 4)), False, False, False
        saved = {name for name in SAVED if self.state.regs.get(name) == ("E", name)}
        for insn in later:
            if insn.name == "call":
                break
            if insn.name == "push" and insn.ops[0] in saved:
                return False  # registers are kept below the locals
            saved.difference_update(insn.ops[:1])
        for how, places in self._uses(later, room=size):
            if how == "call":
                if empty and not is_copied:
                    return False
                is_called, is_making = is_called or not is_making, False
            elif how == "free":
                if is_called and places.start >= size:
                    return True
            elif how == "copy":
                is_copied |= places.start == 0 and not is_called
            elif how in ("escape", "made") and is_copied:
                empty.clear()  # a constructor fills it, or a callee with its result
                is_making = how == "made"
            elif places.start < size and places.stop > 0:
                if how not in ("store", "made"):
                    return False
                is_copied |= how == "made"
                is_making = how == "made"
                empty -= {at for at in empty if at in places}
        return is_called and (is_copied or self._is_taken_off(size))

    def _to_the_end(self) -> Iterator[Insn]:
        """The rest of the block, and one way from there to where the function returns, if there is one."""
        block, index = self._after
        yield from block.insns[index:]
        ways, seen = [(block, ())], set()
        while ways:
            block, way = ways.pop()
            if block.insns and block.insns[-1].name == "ret":
                for one in way:
                    yield from one.insns
                return
            if block.va not in seen:
                seen.add(block.va)
                after = [self.code.blocks[at] for at in block.after if at not in seen]
                ways += [(one, (*way, one)) for one in reversed(after)]

    def _is_touched(self, size: int, is_stored: bool = False) -> bool:
        """Whether the function can use the room that is made now itself, from then on, or its address. What
        nobody reads is no local of optimised code, also not one that `is_stored`. It is told only where one
        way leads to where the room is gone, at the `ret` or before."""
        later, sp, frame = self._later(), self.state.sp, self._frame()
        if self.is_unoptimised or sp is None:
            return True
        at, unknown, places, seen = -size, 0, [], []  # `at` is from where `esp` is before that
        most = 0  # that callees which are not known can have taken off, if none took the room
        popped, is_gone = None, False  # by all of them, and whether the room is, whatever they took
        for insn in later:
            name, ops = insn.name, insn.ops
            is_gone |= at >= 0
            if is_gone and not unknown:
                break
            if name == "call":
                pops = self.pops.get(ops[0]) if isinstance(ops[0], int) else None
                if pops is None:
                    unknown, most = unknown + 1, max(-size - at, 0)
                at += pops or 0
                continue
            for index, op in enumerate(() if is_gone else ops):
                if is_stored and index == 0 and (name == "mov" or name in _FLOAT_STORES):
                    continue
                if op == "esp" and (index or name == "push"):
                    places.append((at, 1, unknown, most))
                elif isinstance(op, Mem) and op.base == "esp":
                    places.append((at + op.disp, max(op.size, 1), unknown, most))
                elif isinstance(op, Mem) and op.base == "ebp" and frame is not None:
                    seen.append(range(frame + op.disp, frame + op.disp + max(op.size, 1)))
            if name in ("push", "pop"):
                at += 4 if name == "pop" else -4
            elif name == "ret":
                popped = -sp - at  # as it finds its address
                break
            elif name == "leave":
                break  # nothing tells what is left open for a callee that is not known
            elif ops and ops[0] == "esp" and name not in _READERS:
                if name not in ("add", "sub") or not isinstance(ops[1], int):
                    return True
                at += (ops[1] - (ops[1] >> 31 << 32)) * (1 if name == "add" else -1)
        else:
            if at < 0 and not is_gone:
                return True
        for start, width, calls, most in places:  # before the last one of them, a part of it
            low, high = 0, most if popped is None else min(most, popped)
            if calls == unknown and popped is not None:
                low = high = popped
            seen.append(range(start + low, start + high + width))
        return (popped or 0) < 0 or any(one.start < 0 and one.stop > -size for one in seen)

    def _is_taken_off(self, size: int) -> bool:
        """Whether a callee that is not known, a pointer or an import, took off the room that is made now:
        up to the end of the function, only what lay there before is."""
        there, more, unsure, is_called = -(self.state.sp or 0), 0, 0, False
        for insn in self._to_the_end():
            name, target = insn.name, insn.ops[0] if insn.ops else None
            if name == "ret":
                return is_called and more <= there and (
                    more + unsure < there + size or not self._is_touched(size, is_stored=True)
                )
            if name == "call":
                pops = self.pops.get(target) if isinstance(target, int) else None
                more += pops or 0 if is_called else 0
                if pops is None:
                    # All later ones together take off no more than what was pushed since the first and
                    # is not cleaned up when the last is called: if one before it did, less is there.
                    is_called, unsure = True, max(-more, 0)
            elif is_called and name in ("push", "pop"):
                more += 4 if name == "pop" else -4
            elif target == "esp" and name not in _READERS or name == "leave":
                if name not in ("add", "sub") or not isinstance(insn.ops[1], int):
                    return False
                step = (insn.ops[1] - (insn.ops[1] >> 31 << 32)) * (1 if name == "add" else -1)
                more += step if is_called else 0
        return False


def _is_for_object(register: str, later: Sequence[Insn]) -> bool:
    """Whether a copy of `esp` is still to be used for what lies there: by a constructor, by a callee that
    returns an object, or for a store. A check of the stack compares it only."""
    for insn in later:
        name, ops = insn.name, insn.ops
        if ops == ("ecx", register) and name == "mov" or name == "push" and ops[0] == register or (
            any(isinstance(op, Mem) and op.base == register for op in ops)
        ):
            return True
        if register in ops or name[0] == "j" or name in ("ret", "leave"):
            return False
    return False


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
