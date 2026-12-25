"""Follows MC68000 code from its entries: basic blocks, callees, and the tables that jumps go through.

Tables lie between the instructions, so code is only what something leads to. A jump whose table is
not understood is listed as unresolved, and never passed over.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator, Sequence

from arch.m68k_decode import (
    ABS_L,
    ABS_W,
    IND,
    INDEX,
    PC_DISP,
    PC_INDEX,
    M68kInsn,
    Operand,
    decode,
    shape_of,
    signed,
)
from modes.mode_c_blocks import Step, blocks_of

Read = Callable[[int, int], bytes | None]
_LONGEST = 10  # bytes of an instruction
_LOOK_BACK = 12  # instructions before a jump
_MOST_ENTRIES = 512
_START = -2  # stands for whoever calls the entries


@dataclass(frozen=True)
class M68kFlow:
    """`blocks` maps each instruction that can be reached to the first one of its block. `callees` and
    `exits` are what lies outside: subroutines, and places that control goes to for good."""

    insns: dict[int, M68kInsn]
    blocks: dict[int, int]
    callees: tuple[int, ...]
    exits: tuple[int, ...]
    tables: dict[int, tuple[int, ...]]  # the jump or call, and where its table leads
    unresolved: tuple[int, ...]  # jumps that may go anywhere
    unknown_calls: tuple[int, ...]


def reader(image: bytes, base: int = 0) -> Read:
    def read(va: int, size: int) -> bytes | None:
        at = va - base
        return image[at : at + size] if 0 <= at and at + size <= len(image) else None

    return read


def insn_at(read: Read, va: int) -> M68kInsn | None:
    for size in (_LONGEST, 8, 6, 4, 2):  # the last instruction of an image may be short
        if (code := read(va, size)) is not None:
            return decode(code, 0, va)
    return None


@dataclass
class _Walker:
    read: Read
    spans: Sequence[tuple[int, int]]
    insns: dict[int, M68kInsn] = field(default_factory=dict)
    before: dict[int, M68kInsn] = field(default_factory=dict)  # by the address behind it

    def inside(self, va: int) -> bool:
        return any(first <= va < end for first, end in self.spans)

    # What a register held, from the instructions in front of the jump

    def _history(self, insn: M68kInsn) -> Iterator[M68kInsn]:
        at = insn.va
        for _ in range(_LOOK_BACK):
            earlier = self.before.get(at)
            if earlier is None or not earlier.falls_through:
                return
            yield earlier
            at = earlier.va

    def _writer(self, insn: M68kInsn, register: str) -> M68kInsn | None:
        """The nearest instruction before that sets the register."""
        for earlier in self._history(insn):
            name, text = earlier.mnemonic, earlier.op_str
            if text.rsplit(", ", 1)[-1] == register:
                return earlier
            if name.startswith(("exg", "movem", "db")) or earlier.flow_kind.endswith("call"):
                return None  # it may set any register, or several
        return None

    def _words(self, insn: M68kInsn) -> list[int]:
        code = self.read(insn.va, insn.size) or b""
        return [code[at] << 8 | code[at + 1] for at in range(0, len(code), 2)]

    def _place(self, insn: M68kInsn, operand: Operand) -> int | None:
        """The address of an operand that names one, without its index."""
        words = self._words(insn)
        if operand.kind in (PC_DISP, PC_INDEX):
            at = insn.va + 2 * operand.word
            word = words[operand.word]
            return at + (signed(word, 16) if operand.kind == PC_DISP else signed(word & 0xFF, 8))
        if operand.kind == ABS_W:
            return signed(words[operand.word], 16) & 0xFFFFFF
        if operand.kind == ABS_L:
            return (words[operand.word] << 16 | words[operand.word + 1]) & 0xFFFFFF
        if operand.kind in (IND, INDEX):
            made = self._writer(insn, f"a{operand.register}")
            if made is None or made.opword & 0xF1C0 != 0x41C0:  # LEA
                return None
            base = self._place(made, shape_of(made.opword).operands[0])
            near = signed(words[operand.word] & 0xFF, 8) if operand.kind == INDEX else 0
            return None if base is None else base + near
        return None

    def _loaded(self, insn: M68kInsn, register: str) -> tuple[str, int] | None:
        """How the register got its value from a table: (`word`, `long` or `added`, the table)."""
        made = self._writer(insn, register)
        if made is None:
            return None
        how = {0x3000: "word", 0x2040: "long", 0xD0C0: "added"}.get(made.opword & 0xF1C0)
        shape = shape_of(made.opword)
        if how is None or shape is None or shape.operands[0].kind not in (PC_INDEX, INDEX):
            return None
        table = self._place(made, shape.operands[0])
        return None if table is None else (how, table)

    # Tables

    def _entries(self, table: int, how: str, base: int) -> tuple[int, ...]:
        """Where the entries lead. A table ends where the first of its own targets starts, where known
        code does, or at an entry that leads to no code."""
        found: list[int] = []
        width, at, end = 4 if how == "long" else 2, table, None
        while len(found) < _MOST_ENTRIES and (end is None or at < end) and at not in self.insns:
            data = self.read(at, width)
            if data is None:
                break
            value = int.from_bytes(data, "big")
            target = value if width == 4 else base + signed(value, 16)
            if target % 2 or target >> 24 or insn_at(self.read, target) is None:
                break
            found.append(target)
            if target > table:
                end = min(end or target, target)
            at += width
        return tuple(found)

    def _jumps(self, table: int) -> tuple[int, ...]:
        """A table of jumps, each as long as the first one."""
        found, first = [], insn_at(self.read, table)
        at = table
        while first and len(found) < _MOST_ENTRIES:
            insn = insn_at(self.read, at)
            if insn is None or insn.flow_kind not in ("branch", "jump") or insn.size != first.size:
                break
            found.append(at)
            at += insn.size
        return tuple(found)

    def table_of(self, insn: M68kInsn) -> tuple[int, ...]:
        operand = shape_of(insn.opword).operands[0]
        if operand.kind in (PC_INDEX, INDEX):
            base = self._place(insn, operand)
            word = self._words(insn)[operand.word]
            index = f"{'a' if word & 0x8000 else 'd'}{word >> 12 & 7}"
            if base is None:
                return ()
            loaded = self._loaded(insn, index)
            if loaded and loaded[0] == "word":
                return self._entries(loaded[1], "word", base)
            return self._jumps(base)
        if operand.kind == IND:
            register = f"a{operand.register}"
            if loaded := self._loaded(insn, register):
                how, table = loaded
                return self._entries(table, how, table) if how != "word" else ()
            place = self._place(insn, operand)
            return () if place is None else (place,)
        return ()


def discover(read: Read, entries: Iterable[int], spans: Sequence[tuple[int, int]]) -> M68kFlow:
    """All that the entries lead to inside the spans, each (first address, end)."""
    entries = tuple(entries)
    walker = _Walker(read, spans)
    steps: dict[int, Step] = {}
    tables: dict[int, tuple[int, ...]] = {}
    callees, exits, lost, unknown = set(), set(), set(), set()
    pending = list(entries)
    while pending:
        at = pending.pop()
        if at in steps:
            continue
        insn = insn_at(read, at) if walker.inside(at) else None
        if insn is None:
            exits.add(at)
            continue
        walker.insns[at] = walker.before[insn.end] = insn
        targets = [insn.target_va] if insn.target_va is not None else []
        if insn.flow_kind in ("indirect_jump", "indirect_call"):
            targets = list(dict.fromkeys(walker.table_of(insn)))
            if targets:
                tables[at] = tuple(targets)
            else:
                (lost if insn.flow_kind == "indirect_jump" else unknown).add(at)
        outside = [target for target in targets if not walker.inside(target)]
        (callees if insn.flow_kind.endswith("call") else exits).update(outside)
        near = tuple(target for target in targets if walker.inside(target))
        steps[at] = Step(at, near, insn.falls_through)
        if insn.falls_through:
            pending.append(insn.end)  # looked at first, so that a jump knows what stood before it
        pending[:0] = near
    ordered, places = [Step(_START, entries, False)], sorted(steps)
    for at, following in zip(places, [*places[1:], None]):
        step, end = steps[at], walker.insns[at].end
        if step.falls and end != following:  # behind a gap, or decoded from its middle too
            step = Step(at, (*step.targets, end), False)
        ordered.append(step)
    blocks = blocks_of(ordered)
    blocks.pop(_START, None)
    return M68kFlow(
        walker.insns, blocks, tuple(sorted(callees)), tuple(sorted(exits)), tables,
        tuple(sorted(lost)), tuple(sorted(unknown)),
    )  # fmt: skip
