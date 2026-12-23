"""Line up the instructions of two functions that do not match, and show where they differ."""
from __future__ import annotations

from dataclasses import dataclass
from difflib import SequenceMatcher
from functools import cached_property
from typing import Iterator, Sequence

from arch import ArchAdapter, InsnView
from arch.base import PcRelField
from core.schema import SliceRecord
from formats.base import covered_bytes
from matching.reloc_compare import label

CONTEXT_LINES = 2
MAX_LINES = 80
_COLUMN = 44


class Listing:
    """The instructions of one function, with a key each that is equal for equal instructions."""

    def __init__(
        self, record: SliceRecord, adapter: ArchAdapter, code: bytes, masked: bytes,
        fields: Sequence[PcRelField],
    ) -> None:  # fmt: skip
        self.record, self.adapter, self._code = record, adapter, code
        self.insns: list[InsnView] = adapter.disasm(code)
        decoded = sum(insn.size for insn in self.insns)
        if rest := code[decoded:]:  # less than one instruction
            self.insns.append(InsnView(decoded, len(rest), ".byte", rest.hex(), rest))
        # Fields of branches inside the function are left out of the keys, because they change
        # whenever an instruction between branch and target does. `align` compares the targets.
        blank, self.branch_targets = bytearray(masked), {}
        relocated = covered_bytes(adapter, record.relocs)
        for found in fields:
            target = found.target - record.va
            if 0 <= target < record.size and relocated.isdisjoint(found.byte_range):
                self.branch_targets[found.offset] = target
                start, mask = adapter.reloc_field(found.kind, found.offset)
                for index, bits in enumerate(mask, start):
                    blank[index] &= ~bits & 0xFF
        self.keys = [bytes(blank[i.offset : i.offset + i.size]) for i in self.insns]

    @cached_property
    def index_at(self) -> list[int]:
        """For each byte, the index of its instruction."""
        return [index for index, insn in enumerate(self.insns) for _ in range(insn.size)]

    @cached_property
    def references(self) -> dict[int, list[str]]:
        found: dict[int, list[str]] = {}
        for site in self.record.relocs:
            found.setdefault(self.index_at[site.offset], []).append(label(site))
        return found

    def text(self, index: int | None) -> str:
        if index is None:
            return ""
        insn = self.insns[index]
        names = " ".join(f"<{name}>" for name in self.references.get(index, ()))
        return f"{insn.offset:4x} {insn.mnemonic} {insn.op_str} {names}".rstrip()


@dataclass
class Row:
    target: int | None
    compiled: int | None
    shape: str = ""  # empty when the two instructions are the same


@dataclass
class Alignment:
    target: Listing
    compiled: Listing
    rows: list[Row]
    # Target offsets to compiled offsets, for code that moved; None when nothing did.
    moved: dict[int, int] | None = None
    same_arch: bool = True

    def mark(self, target_offsets: set[int], compiled_offsets: set[int]) -> None:
        """Count the instructions at these offsets as different because of what they refer to."""
        targets = {self.target.index_at[offset] for offset in target_offsets}
        compiled = {self.compiled.index_at[offset] for offset in compiled_offsets}
        for row in self.rows:
            if not row.shape and (row.target in targets or row.compiled in compiled):
                row.shape = "reference"

    @property
    def ratio(self) -> float:
        """Share of both functions' bytes that is in matching instructions."""
        if not self.same_arch:
            return 0.0
        same = sum(self.target.insns[row.target].size for row in self.rows if not row.shape)
        return 2 * same / (self.target.record.size + self.compiled.record.size)

    @property
    def shapes(self) -> tuple[str, ...]:
        return tuple(sorted({row.shape for row in self.rows if row.shape}))


def _matching_blocks(ours: list[bytes], theirs: list[bytes]) -> Iterator[tuple[int, int, int, int]]:
    """Consecutive (target start, end, compiled start, end); equal runs have equal content.

    The equal start and end are taken off first: near misses are mostly equal, and the search is
    quadratic in what is left.
    """
    shorter = min(len(ours), len(theirs))
    head = next((i for i in range(shorter) if ours[i] != theirs[i]), shorter)
    rest = shorter - head
    tail = next((i for i in range(rest) if ours[-1 - i] != theirs[-1 - i]), rest)
    yield 0, head, 0, head
    middle = ours[head : len(ours) - tail], theirs[head : len(theirs) - tail]
    for _, a, b, c, d in SequenceMatcher(None, *middle).get_opcodes():
        yield head + a, head + b, head + c, head + d
    yield len(ours) - tail, len(ours), len(theirs) - tail, len(theirs)


def align(target: Listing, compiled: Listing, same_arch: bool, same_bytes: bool) -> Alignment:
    """Pair up the instructions of both functions."""
    rows = []
    if same_bytes:
        rows = [Row(index, index) for index in range(len(target.insns))]
        return Alignment(target, compiled, rows)
    for a, b, c, d in _matching_blocks(target.keys, compiled.keys):
        for step in range(max(b - a, d - c)):
            one = a + step if a + step < b else None
            other = c + step if c + step < d else None
            rows.append(Row(one, other, _shape(target, compiled, one, other)))
    pairs = {row.target: row.compiled for row in rows if not row.shape}
    paired = set(pairs.values())
    for row in rows:
        if not row.shape and not _same_branch(target, compiled, pairs, paired, row):
            row.shape = "branch-target"
    result = Alignment(target, compiled, rows, same_arch=same_arch)
    if any(target.insns[i].offset != compiled.insns[j].offset for i, j in pairs.items()):
        result.moved = {
            target.insns[i].offset + step: compiled.insns[j].offset + step
            for i, j in pairs.items()
            for step in range(target.insns[i].size)
        }
    return result


def _shape(target: Listing, compiled: Listing, one: int | None, other: int | None) -> str:
    if one is None or other is None:
        return "insert" if one is None else "delete"
    if target.keys[one] == compiled.keys[other]:
        return ""
    same = target.insns[one].mnemonic == compiled.insns[other].mnemonic
    return "operand" if same else "opcode"


def _same_branch(
    target: Listing, compiled: Listing, pairs: dict[int, int], paired: set[int], row: Row
) -> bool:
    """Whether a branch goes to instructions that are each other's counterparts.

    A destination that itself differs has no counterpart; its own row reports that.
    """
    one, other = target.insns[row.target], compiled.insns[row.compiled]
    for step in range(one.size):
        ours = target.branch_targets.get(one.offset + step)
        theirs = compiled.branch_targets.get(other.offset + step)
        if ours is None and theirs is None:
            continue
        if ours is None or theirs is None:
            return False
        to_target, to_compiled = target.index_at[ours], compiled.index_at[theirs]
        if to_target not in pairs and to_compiled not in paired:
            continue
        inside = ours - target.insns[to_target].offset
        if pairs.get(to_target) != to_compiled:
            return False
        if inside != theirs - compiled.insns[to_compiled].offset:
            return False
    return True


def diff_lines(alignment: Alignment) -> tuple[str, ...]:
    """Differing rows with a little context: target on the left, compiled on the right."""
    rows = alignment.rows
    near = {
        index
        for at, row in enumerate(rows)
        if row.shape
        for index in range(at - CONTEXT_LINES, at + CONTEXT_LINES + 1)
    }
    lines, skipped = [], False
    for index, row in enumerate(rows):
        if index not in near:
            skipped = True
            continue
        if len(lines) >= MAX_LINES:
            left = sum(bool(later.shape) for later in rows[index:])
            lines.append(f"... {left} more differing rows")
            break
        if skipped and lines:
            lines.append("...")
        skipped = False
        left = alignment.target.text(row.target)
        right = alignment.compiled.text(row.compiled)
        mark = "!" if row.shape else " "
        lines.append(f"{mark} {left:<{_COLUMN}} | {right}  {row.shape}".rstrip())
    return tuple(lines)
