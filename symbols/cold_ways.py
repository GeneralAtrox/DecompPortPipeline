"""What runs next in a function, for sure or on one way, and where that way has the stack.

`esp` is at the return address when a function returns, and where a register of the caller was kept when
that one is taken back. So a way to there tells what callees took off before it, also behind a branch.
"""
from __future__ import annotations

from collections.abc import Iterator

from symbols.cold_code import Block, ColdCode, Insn
from symbols.cold_places import Places

_MAX_LATER = 64  # instructions, from which on no further block is looked at
_MAX_BLOCKS = 64  # that a way out is looked for in


class Ways(Places):
    """The part of `Flow` that knows which code follows."""

    code: ColdCode
    _after: tuple[Block, int]  # where the next instruction is
    _last: Block  # where the last `_later` ended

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
        ways, seen = [(at, 0) for at in reversed(self._last.after)], set()
        while ways and len(seen) < _MAX_BLOCKS:
            at, moved = ways.pop()
            if at in seen or at not in self.code.blocks:
                continue
            seen.add(at)
            block = self.code.blocks[at]
            for insn in block.insns:
                name, target = insn.name, insn.ops[0] if insn.ops else None
                if name == "ret":
                    return -moved
                if name == "pop" and target in kept and moved >= 0:
                    return kept[target] - moved
                step = self._step(insn)
                if step is None:
                    break
                moved += step
            else:
                ways += [(after, moved) for after in reversed(block.after)]
        return None

    def _step(self, insn: Insn) -> int | None:
        """By how much an instruction moves `esp`, None if that is not known."""
        name, target = insn.name, insn.ops[0] if insn.ops else None
        if name in ("push", "pop"):
            return -4 if name == "push" else 4
        if name == "call":
            return self.pops.get(target) if isinstance(target, int) and target not in self.helpers else None
        if name == "leave" or name == "ret":
            return None
        if target != "esp" or name in ("cmp", "test"):
            return 0
        if name not in ("add", "sub") or not isinstance(insn.ops[1], int):
            return None
        return (insn.ops[1] - (insn.ops[1] >> 31 << 32)) * (1 if name == "add" else -1)
