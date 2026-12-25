"""What runs next in a function, for sure or on one way, and where that way has the stack.

`esp` is at the return address when a function returns, and where a register of the caller was kept when
that one is taken back. So a way to there tells what callees took off before it, also behind a branch.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Container, Iterator

from symbols.cold_code import Block, ColdCode, Insn, Mem, written_registers
from symbols.cold_facts import SAVED
from symbols.cold_places import Places

_MAX_LATER = 64  # instructions, from which on no further block is looked at
_MAX_BLOCKS = 64  # that a way out is looked for in
_MAX_VISITS = 512  # of these blocks, each with other callees in the registers
_IN_ORDER = sorted(SAVED)
Loaded = dict[str, object]  # each of `SAVED`, with the function or the global pointer that it has, else None
_KEPT = "popal"  # in `Loaded`: all of it, as it was at the last `pushal`


class Ways(Places):
    """The part of `Flow` that knows which code follows."""

    code: ColdCode
    _after: tuple[Block, int]  # where the next instruction is
    _last: Block  # where the last `_later` ended
    word: Callable[[int], int | None] = staticmethod(lambda _: None)  # of the program's data
    leaves_all: Collection[int] = frozenset()  # `cold_stack.leaves_all`, from an earlier run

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
        self._last = block
        return found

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

    def _kept(self) -> dict[str, int]:
        """Where registers of the caller were pushed. A `pop` of one finds `esp` there."""
        return {value[1]: at for at, value in self.state.stack.items() if value and value[0] == "E"}

    def _level_behind(self, loaded: Loaded) -> int | None:
        """Where `esp` is behind what `_later` gave, from where the return address lies. None if every way
        from there has a callee that is not known, or ends with a frame. `loaded` is as it is behind that."""
        kept, blocks = self._kept(), set()
        ways, seen = [(at, 0, "", loaded) for at in reversed(self._last.after)], set()
        while ways and len(blocks) < _MAX_BLOCKS and len(seen) < _MAX_VISITS:
            at, moved, before, loaded = ways.pop()
            # Where a block was left for a callee that is not known, another way can have a known one
            visit = (at, *(self._taken_by(loaded[name]) for name in _IN_ORDER))
            if visit in seen or at not in self.code.blocks:
                continue
            seen.add(visit)
            blocks.add(at)
            block, loaded = self.code.blocks[at], dict(loaded)  # each way has its own
            for insn in block.insns:
                name, target = insn.name, insn.ops[0] if insn.ops else None
                if name == "ret":
                    return -moved
                if name == "pop" and target in kept and moved >= 0 and before != "push":
                    return kept[target] - moved
                before, step = name, self._step(insn, loaded)
                if step is None:
                    break
                moved += step
            else:
                ways += [(after, moved, before, loaded) for after in reversed(block.after)]
        return None

    def _at_slot(self, callee: object) -> object:
        """A callee in a register as the pointer that it was loaded from, if that is a global or an import:
        `mov esi, [slot]; call esi`, or as the function itself: `mov esi, offset f`. A field or the slot of a
        vtable is none, that can be another one each time."""
        value = self.state.regs.get(callee) if isinstance(callee, str) else None
        if value and value[0] == "K" and value[1] in self.pops:
            return value[1]
        is_flat = value and value[0] == "F" and value[1][0] == "K" and not value[2]
        return Mem(4, None, None, 1, value[1][1]) if is_flat else callee

    def _loaded(self) -> Loaded:
        """What a look ahead begins with, see `follow_loads`. From there on only that tells what a register
        has: `state` is as it was at the instruction that is looked ahead from."""
        slots = {name: self._at_slot(name) for name in SAVED}
        return {name: None if isinstance(slot, str) else slot for name, slot in slots.items()}

    def _function(self, callee: object) -> int:
        """The function that an operand calls, 0 if that is not known. All that one pointer can point to is
        called alike, so the one that it has before anything runs speaks for all of them."""
        if isinstance(callee, Mem) and callee.base is None and callee.index is None:
            callee = self.word(callee.disp)
            return callee if callee in self.pops else 0
        return callee if isinstance(callee, int) else 0

    def _taken_by(self, callee: object) -> int | None:
        """Bytes that a callee takes off, None if that is not known. One in a register is not: that has to be
        given as what the register has there, by `_at_slot` or `called_by`. A number is a function, or nothing:
        never the slot that lies at that address."""
        slot = callee if isinstance(callee, int) and callee in self.pops else None
        if isinstance(callee, Mem) and callee.base is None and callee.index is None:
            slot = callee.disp
        if slot in self.leaves_all:
            return 0
        function = self._function(callee)
        return self.pops.get(function) if function not in self.helpers else None

    def _step(self, insn: Insn, loaded: Loaded) -> int | None:
        """By how much an instruction that lies ahead moves `esp`, None if that is not known. `loaded` is
        kept up to date."""
        name, target = insn.name, insn.ops[0] if insn.ops else None
        follow_loads(insn, loaded, self.pops)
        if name in ("push", "pop"):
            return -4 if name == "push" else 4
        if name == "call":
            return self._taken_by(called_by(insn, loaded))
        if name == "leave" or name == "ret":
            return None
        if target != "esp" or name in ("cmp", "test"):
            return 0
        if name not in ("add", "sub") or not isinstance(insn.ops[1], int):
            return None
        return (insn.ops[1] - (insn.ops[1] >> 31 << 32)) * (1 if name == "add" else -1)


def called_by(insn: Insn, loaded: Loaded) -> object:
    """What a `call` that lies ahead has as its operand, one of `SAVED` as what was loaded into it."""
    return loaded.get(insn.ops[0], insn.ops[0])


def follow_loads(insn: Insn, loaded: Loaded, functions: Container[int]) -> None:
    """Note what an instruction leaves in the registers that callees do not change. Whatever writes to one,
    or to a part of it, takes back what it had; only a copy of a register that is followed keeps it."""
    name, ops = insn.name, insn.ops
    found = dict.fromkeys(written_registers(insn))
    if name == "pushal":
        loaded[_KEPT] = dict(loaded)
    elif name == "popal":
        found = loaded.pop(_KEPT, found)
    elif name == "mov" and ops[0] in loaded:
        found[ops[0]] = _slot_of(ops[1], loaded, functions)
    elif name in ("xchg", "xadd"):  # the second one gets what the first one had
        found |= {ops[1]: loaded.get(ops[0]), ops[0]: loaded.get(ops[1]) if name == "xchg" else None}
    loaded.update((one, value) for one, value in found.items() if one in SAVED)


def _slot_of(source: object, loaded: Loaded, functions: Container[int]) -> object:
    """A source of `mov` as a callee: a function, a pointer at one place, or what another register has."""
    if isinstance(source, Mem):
        return source if source.base is None and source.index is None else None
    if isinstance(source, int):
        return source if source in functions else None
    return loaded.get(source)
