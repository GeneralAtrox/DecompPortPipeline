"""What runs next in a function, for sure or on one way, and where that way has the stack.

`esp` is at the return address when a function returns, and where a register of the caller was kept when
that one is taken back. So a way to there tells what callees took off before it, also behind a branch.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterator

from symbols.cold_code import Block, ColdCode, Insn, Mem
from symbols.cold_facts import SAVED
from symbols.cold_places import Places

_MAX_LATER = 64  # instructions, from which on no further block is looked at
_MAX_BLOCKS = 64  # that a way out is looked for in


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

    def _level_behind(self) -> int | None:
        """Where `esp` is behind what `_later` gave, from where the return address lies. None if every way
        from there has a callee that is not known, or ends with a frame."""
        kept = self._kept()
        ways, seen = [(at, 0, "", {}) for at in reversed(self._last.after)], set()
        while ways and len(seen) < _MAX_BLOCKS:
            at, moved, before, loaded = ways.pop()
            if at in seen or at not in self.code.blocks:
                continue
            seen.add(at)
            block, loaded = self.code.blocks[at], dict(loaded)
            for insn in block.insns:
                name, target = insn.name, insn.ops[0] if insn.ops else None
                if name == "ret":
                    return -moved
                if name == "pop" and target in kept and moved >= 0 and before != "push":
                    return kept[target] - moved
                before, callee = name, follow_loads(insn, loaded)
                step = self._taken_by(callee) if name == "call" else self._step(insn)
                if step is None:
                    break
                moved += step
            else:
                ways += [(after, moved, before, loaded) for after in reversed(block.after)]
        return None

    def _at_slot(self, callee: object) -> object:
        """A callee in a register as the pointer that it was loaded from, if that is a global or an import:
        `mov esi, [slot]; call esi`. A field or the slot of a vtable is none, that can be another one each time."""
        value = self.state.regs.get(callee) if isinstance(callee, str) else None
        is_flat = value and value[0] == "F" and value[1][0] == "K" and not value[2]
        return Mem(4, None, None, 1, value[1][1]) if is_flat else callee

    def _function(self, callee: object) -> int:
        """The function that an operand calls, 0 if that is not known. All that one pointer can point to is
        called alike, so the one that it has before anything runs speaks for all of them."""
        if isinstance(callee, Mem) and callee.base is None and callee.index is None:
            callee = self.word(callee.disp)
            return callee if callee in self.pops else 0
        return callee if isinstance(callee, int) else 0

    def _taken_by(self, callee: object) -> int | None:
        """Bytes that a callee takes off, None if that is not known. A register that callees do not change
        can have one for several calls."""
        callee = self._at_slot(callee) if callee in SAVED else callee
        slot = callee if isinstance(callee, int) else None
        if isinstance(callee, Mem) and callee.base is None and callee.index is None:
            slot = callee.disp
        if slot in self.leaves_all:
            return 0
        function = self._function(callee)
        return self.pops.get(function) if function not in self.helpers else None

    def _step(self, insn: Insn) -> int | None:
        """By how much an instruction moves `esp`, None if that is not known."""
        name, target = insn.name, insn.ops[0] if insn.ops else None
        if name in ("push", "pop"):
            return -4 if name == "push" else 4
        if name == "call":
            return self._taken_by(target)
        if name == "leave" or name == "ret":
            return None
        if target != "esp" or name in ("cmp", "test"):
            return 0
        if name not in ("add", "sub") or not isinstance(insn.ops[1], int):
            return None
        return (insn.ops[1] - (insn.ops[1] >> 31 << 32)) * (1 if name == "add" else -1)


def follow_loads(insn: Insn, loaded: dict[str, object]) -> object:
    """What a `call` that lies ahead has as its operand, a register as what was loaded into it on the way."""
    target = insn.ops[0] if insn.ops else None
    if insn.name == "call":
        return loaded.get(target, target) if isinstance(target, str) else target
    if target in SAVED and insn.name not in ("push", "cmp", "test"):
        loaded[target] = insn.ops[1] if insn.name == "mov" else None
    return target
