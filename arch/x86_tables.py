"""Inline x86 jump tables: where they end, so that decoding can go on behind them.

MSVC puts a switch's table of addresses, and sometimes a table of byte indexes into it, inside the
function. Code may follow. What cannot be shown to be table is decoded, never passed over: a call
hidden there would otherwise go unnoticed. Bytes behind the addresses are only a table where an
instruction reads them, and only as far as the comparison before it lets the index go.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import capstone
from capstone import x86_const as x86

from core.schema import RelocSite

_ENTRY = 4
_LONGEST_BIAS = 256  # `jmp [eax*4 + table-4]` for a switch whose first case is 1
_FAMILIES = {
    getattr(x86, f"X86_REG_{name}"): group
    for group, names in enumerate(
        ("AL AH AX EAX", "BL BH BX EBX", "CL CH CX ECX", "DL DH DX EDX", "SIL SI ESI", "DIL DI EDI",
         "BPL BP EBP", "SPL SP ESP")  # fmt: skip
    )
    for name in names.split()
}

Place = tuple[int, ...]  # a register, or the parts of a memory operand


def _place(operand: capstone.x86.X86Op) -> Place | None:
    if operand.type == x86.X86_OP_REG:
        return (operand.reg,)
    if operand.type == x86.X86_OP_MEM:
        memory = operand.mem
        return memory.base, memory.index, memory.scale, memory.disp, operand.size
    return None


class IndexBounds:
    """The highest value of each register or variable, known from `cmp x, imm` and the `ja` or
    `jae` that leaves when it is higher."""

    def __init__(self) -> None:
        self._compared: tuple[Place, int] | None = None
        self._highest: dict[Place, int] = {}

    def highest(self, register: int) -> int | None:
        return self._highest.get((register,))

    def forget(self) -> None:
        self._compared = None
        self._highest.clear()

    def step(self, insn: capstone.CsInsn) -> None:
        if insn.id == x86.X86_INS_CMP:
            left, right = insn.operands
            place = _place(left)
            known = place and right.type == x86.X86_OP_IMM and right.imm >= 0
            self._compared = (place, right.imm) if known else None
        elif insn.id in (x86.X86_INS_JA, x86.X86_INS_JAE):
            if self._compared:
                place, value = self._compared
                self._highest[place] = value - (insn.id == x86.X86_INS_JAE)
        elif insn.id in (x86.X86_INS_JMP, x86.X86_INS_RET, x86.X86_INS_CALL):
            self.forget()
        elif self._compared or self._highest:
            self._write(insn)

    def _write(self, insn: capstone.CsInsn) -> None:
        operands, copied = insn.operands, None
        if insn.id in (x86.X86_INS_MOV, x86.X86_INS_MOVZX) and (source := _place(operands[1])):
            copied = self._highest.get(source)
        written = set(insn.regs_access()[1])
        if x86.X86_REG_EFLAGS in written:
            self._compared = None
        families = {_FAMILIES.get(register) for register in written} - {None}
        stores = bool(operands) and operands[0].type == x86.X86_OP_MEM
        for place in list(self._highest):
            registers = place if len(place) == 1 else place[:2]
            changed = any(_FAMILIES.get(register) in families for register in registers)
            if changed or stores and len(place) > 1:
                del self._highest[place]
        if self._compared and any(_FAMILIES.get(r) in families for r in self._compared[0][:2]):
            self._compared = None
        if copied is not None and operands[0].type == x86.X86_OP_REG:
            self._highest[(operands[0].reg,)] = copied


@dataclass
class CodeMap:
    """What is known about the layout of one function while it is being decoded."""

    code: bytes
    base_va: int | None  # the address of a linked function, whose tables hold addresses
    relocs: dict[int, RelocSite]
    tables: set[int] = field(default_factory=set)
    indexes: dict[int, int] = field(default_factory=dict)  # byte table: its highest index
    reached: set[int] = field(default_factory=set)  # where jumps and table entries lead
    decoded: set[int] = field(default_factory=set)  # where an instruction was read
    passed: set[int] = field(default_factory=set)  # bytes of addresses in tables
    bounds: IndexBounds = field(default_factory=IndexBounds)

    def add_table(self, start: int, of_addresses: bool) -> None:
        if of_addresses:
            places = range(start, min(start + _LONGEST_BIAS, len(self.code)), _ENTRY)
            start = next((at for at in places if self.entry(at) is not None), start)
        self.tables.add(start)

    def add_indexes(self, start: int, register: int) -> None:
        """An instruction reads the byte at `start` plus the value of `register`."""
        highest = self.bounds.highest(register)
        if highest is not None:
            self.indexes[start] = max(highest, self.indexes.get(start, 0))

    def entry(self, at: int) -> int | None:
        """The offset that a table entry at `at` leads to, or None if there is no entry."""
        if at + _ENTRY > len(self.code):
            return None
        if site := self.relocs.get(at):
            target = site.addend if site.target_kind == "self" else -1
        elif self.base_va is None:
            return None
        else:
            target = int.from_bytes(self.code[at : at + _ENTRY], "little") - self.base_va
        return target if 0 <= target < len(self.code) else None

    def _entries(self, start: int) -> list[int]:
        found: list[int] = []
        at = start
        while (at == start or at not in self.tables | self.reached) and (
            target := self.entry(at)
        ) is not None:
            found.append(target)
            at += _ENTRY
        return found

    def _after_indexes(self, at: int, count: int) -> int:
        """The end of the byte table at `at`, which selects from `count` addresses, or `at`.

        An instruction may name a place before the table, if the lowest index is not 0.
        """
        ends = [start + top + 1 for start, top in self.indexes.items() if start <= at]
        end = max(ends, default=at)
        table = self.code[at:end]
        is_table = at < end <= len(self.code) and all(index < count for index in table)
        return end if is_table and self.reached.isdisjoint(range(at, end)) else at

    def after_table(self, start: int) -> tuple[int, int]:
        """(where the table at `start` ends, up to where the bytes behind it have no owner).

        The two are equal where code that is known to be reached, or another table, follows.
        """
        entries = self._entries(start)
        self.reached.update(entries)
        at = start + _ENTRY * len(entries)
        self.passed.update(range(start, at))
        if entries:
            at = self._after_indexes(at, len(entries))
        known = self.tables | self.reached
        if entries and at in known:
            return at, at
        return at, min((place for place in known if place > at), default=len(self.code))

    def missed(self) -> list[int]:
        """Places that a jump leads to where no instruction was read: they lie in what was taken
        for a table, or decoding went past them out of step."""
        known = self.decoded | self.passed
        return sorted(at for at in self.reached - known if 0 <= at < len(self.code))
