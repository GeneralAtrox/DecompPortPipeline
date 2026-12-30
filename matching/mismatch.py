"""Classify mismatched instructions while both complete listings are available."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from itertools import groupby
from typing import TYPE_CHECKING

from arch import InsnView
from core.codec import Record
from matching.slot_map import compare_listings

if TYPE_CHECKING:
    from matching.alignment import Alignment, Listing, Row


@dataclass(frozen=True)
class MismatchClass(Record):
    """Each flag says that at least one complete difference has this shape."""

    x87_stack_swap: bool = False
    inline_budget_or_helper: bool = False
    regalloc_only: bool = False
    schedule_perm: bool = False
    frame_layout: bool = False
    slot_perm_only: bool = False


_REG = re.compile(
    r"\b(?P<byte>[abcd][lh]|[sd]il|[bs]pl|r\d+b)\b|"
    r"\b(?P<word>[abcd]x|[sd]i|[bs]p|r\d+w)\b|"
    r"\b(?P<dword>e(?:[abcd]x|[sd]i|[bs]p)|r\d+d|w\d+)\b|"
    r"\b(?P<general>r(?:[abcd]x|[sd]i|[bs]p)|[rx]\d+)\b|"
    r"\b(?P<fp>f\d+)\b|\b(?P<vector>xmm\d+)\b|\b(?P<wide>ymm\d+)\b"
)
_X87 = {"fsubr": "fsub", "fsubrp": "fsubp", "fdivr": "fdiv", "fdivrp": "fdivp", "fcomp": "fcom"}
_CALLS = {"call", "bl", "bctrl", "jsr", "bsr"}


def _x87(left: list[InsnView], right: list[InsnView]) -> bool:
    def ops(side):
        return Counter(_X87.get(i.mnemonic, i.mnemonic) for i in side if i.mnemonic != "fxch")

    names = {i.mnemonic for i in left + right}
    if "fxch" not in names and not names.intersection(_X87):
        return False
    return ops(left) == ops(right) and (
        "fxch" in names or Counter(i.mnemonic for i in left) != Counter(i.mnemonic for i in right)
    )


def _expanded(left: list[InsnView], right: list[InsnView]) -> bool:
    return (len(left) == 1 and left[0].mnemonic in _CALLS and len(right) >= 5
            and all(i.mnemonic not in _CALLS for i in right))


def _key(insn: InsnView) -> tuple[str, str]:
    return insn.mnemonic, _REG.sub(lambda match: "%" + match.lastgroup, insn.op_str)


def _renamed(left: list[InsnView], right: list[InsnView]) -> bool:
    forward, reverse = {}, {}
    for a, b in zip(left, right):
        if _key(a) != _key(b):
            return False
        for x, y in zip(_REG.finditer(a.op_str), _REG.finditer(b.op_str)):
            if forward.setdefault(x[0], y[0]) != y[0] or reverse.setdefault(y[0], x[0]) != x[0]:
                return False
    return any(x != y for x, y in forward.items())


def _frame(alignment: Alignment) -> tuple[bool, bool]:
    left, right = alignment.target, alignment.compiled
    if left._masked == right._masked:
        return False, False
    bad = {row.target for row in alignment.rows
           if row.shape in ("reference", "branch-target") and row.target is not None}
    bad.update(alignment.bad_ref_rows)
    report = compare_listings(left, right, bad)
    if not report or not report.swaps or not (report.is_bijection or report.frame_size_or_push_diff):
        return False, False
    # One changed offset alone could just be a different array element.
    old, new = zip(*report.swaps)
    perm = report.is_bijection and len(old) >= 2 and set(old) == set(new)
    shift = len({b - a for a, b in report.swaps}) == 1
    layout = perm or (shift and (len(old) >= 2 or report.frame_size_or_push_diff))
    return layout, perm


def _boundaries(listing: Listing) -> set[int]:
    """Split at destinations and after control transfers, including indirect branches."""
    starts = {listing.index_at[at] for at in listing.branch_targets.values()}
    ppc = listing.record.arch.startswith("ppc")
    for index, insn in enumerate(listing.insns):
        op = insn.mnemonic
        if op.startswith(("j", "ret", "loop")) or op in _CALLS or (ppc and op.startswith("b")):
            starts.update((index, index + 1))
    return starts


def _scheduled(alignment: Alignment) -> bool:
    # Equal anchors can separate the deletion and insertion of a moved instruction.
    boundaries = [_boundaries(side) for side in (alignment.target, alignment.compiled)]
    left, right = [], []

    def permuted():
        return left != right and len(left) == len(right) and Counter(left) == Counter(right)

    for row in alignment.rows:
        if row.target in boundaries[0] or row.compiled in boundaries[1] or row.shape == "reference":
            if permuted():
                return True
            left, right = [], []
        if row.target is not None:
            left.append(_key(alignment.target.insns[row.target]))
        if row.compiled is not None:
            right.append(_key(alignment.compiled.insns[row.compiled]))
    return permuted()


def semantic_excess(alignment: Alignment) -> int:
    """Surplus compiled opcode occurrences, ignoring register choices, ordering and padding."""
    def ops(side: Listing) -> Counter[str]:
        return Counter(i.mnemonic for i in side.insns if i.mnemonic not in ("nop", ".byte"))

    return (ops(alignment.compiled) - ops(alignment.target)).total()


def classify(alignment: Alignment, hunks: list[range]) -> MismatchClass:
    if not alignment.same_arch or not hunks:
        return MismatchClass()
    swap = inline = registers = False
    for hunk in hunks:
        rows = alignment.rows[hunk.start:hunk.stop]
        # A call expansion is one contiguous edit. A rename or frame change may have
        # unchanged instructions between the changed ones in the same hunk.
        for changed, run in groupby(rows, key=lambda r: bool(r.shape)):
            if changed:
                one, other = _sides(alignment, list(run))
                inline |= _expanded(one, other) or _expanded(other, one)
        changed_rows = [row for row in rows if row.shape]
        left, right = _sides(alignment, changed_rows)
        if alignment.target.record.arch.startswith("x86"):
            swap |= _x87(left, right)
        if len(left) == len(right) and not any(r.shape in ("reference", "branch-target") for r in rows):
            # A swap may align as delete/equal/insert. Include the equal anchors in
            # the rename so a register cannot be mapped to two different names.
            indices = [idx for idx, row in enumerate(rows) if row.shape]
            before, after = _sides(alignment, rows[indices[0]:indices[-1] + 1])
            registers |= _renamed(before, after)
    frame, perm = _frame(alignment)
    return MismatchClass(swap, inline, registers, _scheduled(alignment), frame, perm)


def _sides(alignment: Alignment, rows: list[Row]) -> tuple[list[InsnView], list[InsnView]]:
    return (
        [alignment.target.insns[r.target] for r in rows if r.target is not None],
        [alignment.compiled.insns[r.compiled] for r in rows if r.compiled is not None],
    )
