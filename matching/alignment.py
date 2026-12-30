"""Line up the instructions of two functions that do not match, and show where they differ."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from functools import cached_property
from typing import Iterator, Sequence

from arch import ArchAdapter, InsnView
from arch.base import PcRelField
from core.schema import SliceRecord
from formats.base import covered_bytes
from matching.mismatch import MismatchClass, classify
from matching.reloc_compare import label

CONTEXT_LINES = 2
MAX_LINES = 120  # shared by the hunks
MIN_HUNK_LINES = 6
MAX_HINTS = 3
_COLUMN = 44


class Listing:
    """The instructions of one function, with a key each that is equal for equal instructions."""

    def __init__(
        self, record: SliceRecord, adapter: ArchAdapter, code: bytes, masked: bytes,
        fields: Sequence[PcRelField],
    ) -> None:  # fmt: skip
        self.record, self.adapter, self._masked = record, adapter, masked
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
    bad_ref_rows: set[int] = field(default_factory=set)

    @property
    def mismatch_class(self) -> MismatchClass:
        """Read the full rows, including reference changes made after initial alignment."""
        return classify(self, _hunks(self.rows))

    def mark(self, target_offsets: set[int], compiled_offsets: set[int]) -> None:
        """Count the instructions at these offsets as different because of what they refer to."""
        targets = {self.target.index_at[offset] for offset in target_offsets}
        compiled = {self.compiled.index_at[offset] for offset in compiled_offsets}
        # A row can already have an operand change. Keep both sides' indices
        # for slot comparison independently of the shape shown in the listing.
        self.bad_ref_rows.update(targets, compiled)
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
        # Linker-written bytes in an embedded table can change instruction boundaries.
        # Only pair by index after both listings have the same boundaries.
        if target.index_at != compiled.index_at:
            def normalized(side: Listing) -> Listing:
                return Listing(side.record, side.adapter, side._masked, side._masked, ())

            target, compiled = normalized(target), normalized(compiled)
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


def _hunks(rows: Sequence[Row]) -> list[range]:
    """Runs of rows that differ, each with a little context around it."""
    hunks: list[range] = []
    for at, row in enumerate(rows):
        if not row.shape:
            continue
        start, stop = max(at - CONTEXT_LINES, 0), min(at + CONTEXT_LINES + 1, len(rows))
        if hunks and start <= hunks[-1].stop:
            hunks[-1] = range(hunks[-1].start, stop)
        else:
            hunks.append(range(start, stop))
    return hunks


def diff_lines(alignment: Alignment, notes: Sequence[str] = ()) -> tuple[str, ...]:
    """Every run of differing rows with a little context: target on the left, compiled on the right.
    All runs get the same number of lines, so a long one loses its middle and hides no later one.
    The `notes` and what the x87 code hints at come last."""
    rows, hunks, lines = alignment.rows, _hunks(alignment.rows), []
    most = max(MIN_HUNK_LINES, MAX_LINES // max(len(hunks), 1))

    def offset(index: int) -> int:
        row = rows[index]
        if row.target is not None:
            return alignment.target.insns[row.target].offset
        return alignment.compiled.insns[row.compiled].offset

    def show(index: int) -> str:
        row = rows[index]
        left, right = alignment.target.text(row.target), alignment.compiled.text(row.compiled)
        mark = "!" if row.shape else " "
        return f"{mark} {left:<{_COLUMN}} | {right}  {row.shape}".rstrip()

    for hunk in hunks:
        if lines:
            lines.append("...")
        if len(hunk) > most:  # what differs counts for more than the context
            differing = [index for index in hunk if rows[index].shape]
            hunk = range(differing[0], differing[-1] + 1)
        if len(hunk) <= most:
            lines += map(show, hunk)
            continue
        back = (most - 1) // 2
        head, middle, tail = hunk[: most - 1 - back], hunk[most - 1 - back : -back], hunk[-back:]
        lines += map(show, head)
        lines.append(
            f"... [{len(middle)} rows in hunk +{offset(middle[0]):#x} .. +{offset(middle[-1]):#x}]"
        )
        lines += map(show, tail)
    return (*lines, *notes, *_x87_hints(alignment, hunks))


_ADDS, _SUBTRACTS = frozenset({"fadd", "faddp"}), frozenset({"fsub", "fsubp", "fsubr", "fsubrp"})
_SUMS = _ADDS | {"fmul", "fmulp"}


def _x87_hints(alignment: Alignment, hunks: Sequence[range]) -> list[str]:
    """What the differing x87 code says of the source, at most a few lines."""
    if not alignment.same_arch or not alignment.target.record.arch.startswith("x86"):
        return []
    found: dict[str, None] = {}
    for hunk in hunks:
        rows = [alignment.rows[index] for index in hunk]
        changed = [row for row in rows if row.shape]
        ours = [alignment.target.insns[r.target] for r in changed if r.target is not None]
        theirs = [alignment.compiled.insns[r.compiled] for r in changed if r.compiled is not None]
        names, others = {insn.mnemonic for insn in ours}, {insn.mnemonic for insn in theirs}
        if "fchs" in names - others and names & _ADDS and others & _SUBTRACTS:
            found["hint: target negates and adds (fchs + faddp: a + (-b)) where compiled "
                  "subtracts (fsub: a - b)"] = None  # fmt: skip
        is_double = any(i.mnemonic[0] == "f" and "qword ptr" in i.op_str for i in ours)
        is_single = any(i.mnemonic == "fadd" and "dword ptr" in i.op_str for i in theirs)
        if is_single and (is_double or {"fxch", "faddp"} <= names):
            found["hint: x87 precision/stack order differs (fxch/faddp vs fadd); check (double) "
                  "cast promotion or float literal suffix"] = None  # fmt: skip
        ours = [alignment.target.insns[r.target] for r in rows if r.target is not None]
        theirs = [alignment.compiled.insns[r.compiled] for r in rows if r.compiled is not None]
        order, other = _call_and_sum_order(ours), _call_and_sum_order(theirs)
        if order != other and Counter(order) == Counter(other):
            found["hint: call cleanup vs x87 op order differs; check explicit parentheses around "
                  "call operands: (fn(...))"] = None  # fmt: skip
    return list(found)[:MAX_HINTS]


def _call_and_sum_order(insns: Sequence[InsnView]) -> list[str]:
    """In which order arguments are pushed or taken off the stack, and x87 values summed."""
    order = []
    for insn in insns:
        if insn.mnemonic in _SUMS:
            order.append("sum")
        elif insn.mnemonic == "push":
            order.append("push")
        elif insn.mnemonic == "add" and insn.op_str.startswith("esp,"):
            order.append("cleanup")
    return order


# --- a listing in less room -------------------------------------------------------------------


def size_of(lines: Sequence[str]) -> int:
    return sum(len(line.encode("utf-8", "replace")) + 1 for line in lines)


def head_and_tail(
    lines: Sequence[str], room: int, note: Callable[[Sequence[str]], str], note_room: int
) -> list[str]:
    """The lines if they fit in `room` bytes. Otherwise the first ones in 70% of it and the last
    ones in the rest, with a `note` of at most `note_room` bytes on those between."""
    if size_of(lines) <= room:
        return list(lines)
    left = max(room - note_room, 0)
    front, head, tail = left * 7 // 10, 0, len(lines)
    while head < tail and (cost := size_of(lines[head : head + 1])) <= front:
        front, left, head = front - cost, left - cost, head + 1
    while tail > head and (cost := size_of(lines[tail - 1 : tail])) <= left:
        left, tail = left - cost, tail - 1
    return [*lines[:head], note(lines[head:tail]), *lines[tail:]]


_LEAST_HUNK = 240  # bytes; with less for each, the hunks would be nothing but notes


def fit_hunks(lines: Sequence[str], room: int) -> list[str]:
    """What `diff_lines` gave in `room` bytes: every hunk gets a fair part, and hints stay."""
    if size_of(lines) <= room:
        return list(lines)
    rows = [line for line in lines if line.startswith(("!", " ", "..."))]
    rest = [line for line in lines if not line.startswith(("!", " ", "..."))]
    hunks: list[list[str]] = [[]]
    for line in rows:
        if line == "...":
            hunks.append([])
        else:
            hunks[-1].append(line)
    room = max(room - size_of(rest) - 4 * (len(hunks) - 1), 0)

    def note(cut: Sequence[str]) -> str:
        return f"... [{len(cut)} lines left out]"

    if room < _LEAST_HUNK * len(hunks) and size_of(rows) > room:
        return [*head_and_tail(rows, room, note, 32), *rest]
    fitted = dict.fromkeys(range(len(hunks)), [])
    for done, index in enumerate(sorted(fitted, key=lambda index: size_of(hunks[index]))):
        fitted[index] = head_and_tail(hunks[index], room // (len(hunks) - done), note, 32)
        room -= size_of(fitted[index])
    found = [line for hunk in fitted.values() for line in ("...", *hunk)]
    return [*found[1:], *rest]
