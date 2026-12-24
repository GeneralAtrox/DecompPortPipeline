"""What the rest of a function does with its stack: whether room that is made there is for arguments of
the next call, for a local, or for an object that a constructor makes where it is passed.

A `struct` is copied, by `mov edx, esp` and stores through that register, or by `rep movsd`; one with a
constructor is made in place, with that register in `ecx`. A local gets its address with `lea`, and is
there until the function ends.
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
    code: ColdCode
    _after: tuple[Block, int]  # where the next instruction is

    def _uses(
        self, later: Sequence[Insn], copies: Mapping[str, int] = MappingProxyType({})
    ) -> Iterator[tuple[str, range]]:
        """What the rest of a block does with the stack, by offset from where `esp` is now. It ends where
        that is not known any more. A plain `mov` to `[esp]` is a "set", as a push would do for an
        argument. A "store" is what no push can do: from the x87 stack, or through a copy of `esp`, that
        a register of `copies` has or gets. "made" is an object whose constructor gets such a copy: as
        much of it as that one is known to use. A place that has a value is no new object."""
        at, pushed, copies, filled = 0, [], dict(copies), set()
        numbers = {name: value[1] for name, value in self.state.regs.items() if value and value[0] == "K"}
        for insn in later:
            name, ops = insn.name, insn.ops
            if name == "call":
                function, own = ops[0] if isinstance(ops[0], int) else 0, copies.get("ecx")
                if own in filled:
                    own = None  # a `struct` was copied there with this register
                if own is not None:
                    yield "made", range(own, own + max(self.object_bytes.get(function, 0), 1))
                yield "call", range(at, at)
                pops = self.pops.get(function)
                if pops is None and (own is None or own < at):
                    return
                at = own if pops is None else at + pops  # what a constructor gets lies below its object
                filled.clear()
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
            for index, op in enumerate(ops):
                if isinstance(op, Mem) and (op.base == "esp" or op.base in copies):
                    start = op.disp + (at if op.base == "esp" else copies[op.base])
                    how = "address" if name == "lea" else "load"
                    if index == 0 and op.index is None and (name == "mov" or name in _FLOAT_STORES):
                        how = "set" if name == "mov" and op.base == "esp" else "store"
                        filled.add(start)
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

    def _only_makes_room(self, later: Sequence[Insn], is_local: bool = False) -> bool:
        """Whether what a `push` stores is replaced before anything can use it: by a value, or by an
        object that is made there. One that is a local gets its address with `lea`."""
        is_unused = self.state.regs.get("ecx") == LEFT
        for how, places in self._uses(later):
            if how == "made" and places.start < 0 and is_unused:
                return True  # one of several `push ecx`, for an object of which not all is seen
            if how == "call" or how != "copy" and 0 in places:
                return how in ("store", "set", "made") or is_local and how == "address"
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
                if empty and not is_copied:  # a call for what the constructor gets can come before it
                    return False
                is_called = True
            elif how == "free":
                if is_called and places.start >= size:
                    return True
            elif how == "copy":
                is_copied |= places.start == 0 and not is_called
            elif how in ("escape", "made") and is_copied:
                empty.clear()  # a constructor fills it, or a callee with its result
            elif places.start < size and places.stop > 0:
                if how not in ("store", "made"):
                    return False
                is_copied |= how == "made"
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
                step = (insn.ops[1] - (insn.ops[1] >> 31 << 32)) * (1 if name == "add" else -1)
                more += step if is_called else 0
                pushed += max(-step, 0) if is_called else 0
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
