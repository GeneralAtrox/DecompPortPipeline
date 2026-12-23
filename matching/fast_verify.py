"""Compare one compiled function with its target, in memory.

An exact match is decided on masked bytes and relocations alone. Only a mismatch is disassembled,
to align the two functions and say what differs.
"""
from __future__ import annotations

import base64
import dataclasses
import time
from dataclasses import dataclass
from functools import cached_property
from typing import Any

from arch import ArchAdapter, get_adapter
from arch.base import FrameInfo, PcRelField
from core.schema import FastVerifyResult, RelocSite, SliceRecord
from formats import BinaryImage, ObjectUnit
from formats.base import covered_bytes, places_referred_to
from matching.alignment import Listing, align, diff_lines
from matching.linked_target import (
    SMALL_DATA_KIND,
    SMALL_DATA_REGISTERS,
    LinkedTarget,
    small_data_register,
)
from matching.reloc_compare import RelocComparer


@dataclass(frozen=True)
class VerifyReport(FastVerifyResult):
    """A FastVerifyResult with a side-by-side listing of what differs; empty when verified."""

    diff_lines: tuple[str, ...] = ()


class _Side:
    """One function with its linker-written fields zeroed."""

    def __init__(self, record: SliceRecord, adapter: ArchAdapter) -> None:
        self.record, self.adapter = record, adapter
        self.relocs = record.relocs
        self.code = record.raw_bytes
        masked = bytearray(adapter.mask_relocs(self.code, record.relocs))
        for site in record.relocs:
            if site.kind == SMALL_DATA_KIND:  # rA is the linker's too; _register_problem checks it
                masked[(site.offset & ~3) + 1] &= ~31 & 0xFF
        self.masked = bytes(masked)

    @cached_property
    def fields(self) -> list[PcRelField]:
        va, linked = self.record.va, self.record.linked
        return self.adapter.pcrel_fields(self.code, va, self.relocs, linked=linked)

    @cached_property
    def listing(self) -> Listing:
        return Listing(self.record, self.adapter, self.code, self.masked, self.fields)

    @cached_property
    def frame(self) -> FrameInfo:
        return self.adapter.analyze_frame(self.code, self.relocs)

    def references_without_reloc(self) -> list[tuple[int, int]]:
        """(offset, distance from the start) of branches that leave the function unrecorded."""
        va, size = self.record.va, len(self.code)
        leaving = [field for field in self.fields if not va <= field.target < va + size]
        if not leaving:
            return []
        covered = covered_bytes(self.adapter, self.relocs)
        return [
            (field.offset, field.target - va)
            for field in leaving
            if covered.isdisjoint(field.byte_range)
        ]


def _register_problem(
    target: _Side, compiled: _Side, one: RelocSite, other: RelocSite
) -> str | None:
    """An EMB_SDA21 instruction whose base register is not what the linker would write."""
    wanted = small_data_register(target.code, one.offset)
    actual = small_data_register(compiled.code, other.offset)
    if actual == wanted or actual == 0 and wanted in SMALL_DATA_REGISTERS:
        return None
    return f"small-data base register is r{actual}, target has r{wanted}"


TargetSides = dict[SliceRecord, _Side]  # targets that were taken apart before


@dataclass
class _Findings:
    messages: list[str]
    target_offsets: set[int]
    compiled_offsets: set[int]
    wrong_register: bool = False

    def add(self, text: str, target: int | None, compiled: int | None) -> None:
        self.messages.append(f"{compiled if target is None else target:#06x}: {text}")
        if target is not None:
            self.target_offsets.add(target)
        if compiled is not None:
            self.compiled_offsets.add(compiled)


def _compare_references(
    target: _Side, compiled: _Side, moved: dict[int, int] | None = None
) -> _Findings:
    """Every reference that differs. `moved` maps target offsets to compiled ones where the code
    is laid out differently; references in instructions without a counterpart are left out."""
    found = _Findings([], set(), set())
    ours, theirs, target_place = target.relocs, compiled.relocs, int
    if moved is not None:
        arrived = set(moved.values())
        ours = [s for s in ours if target.adapter.reloc_field(s.kind, s.offset)[0] in moved]
        theirs = [
            s for s in theirs if compiled.adapter.reloc_field(s.kind, s.offset)[0] in arrived
        ]
        target_place = moved.__getitem__
    comparer = RelocComparer(target.adapter, compiled.adapter)
    for one, other, reason in comparer.compare(ours, theirs, target_place):
        found.add(reason, one and one.offset, other and other.offset)

    by_start = {s.offset & ~3: s for s in theirs if s.kind == SMALL_DATA_KIND}
    for one in ours:
        other = by_start.get(target_place(one.offset & ~3)) if one.kind == SMALL_DATA_KIND else None
        if other and (reason := _register_problem(target, compiled, one, other)):
            found.add(reason, one.offset, other.offset)
            found.wrong_register = True

    for offset, distance in compiled.references_without_reloc():
        found.add(f"branch to {distance:+#x} has no relocation", None, offset)
    # Where the masked code and the relocated fields agree, the target has the same answer.
    if target.masked != compiled.masked or found.messages:
        for offset, distance in target.references_without_reloc():
            found.add(f"target's branch to {distance:+#x} has no relocation", offset, None)
    return found


def _saved_register_diff(target: tuple[str, ...], compiled: tuple[str, ...]) -> tuple[str, ...]:
    """`-reg` is saved only by the target, `+reg` only by the compiled function."""
    changes = [f"-{name}" for name in target if name not in compiled]
    changes += [f"+{name}" for name in compiled if name not in target]
    if not changes and target != compiled:
        changes = [f"order: {' '.join(compiled)}; target has {' '.join(target)}"]
    return tuple(changes)


def _without_alignment(record: SliceRecord) -> SliceRecord:
    """The record without the `nop`s that only align whatever comes after the function.

    `nop`s that a jump table or another reference leads to are part of the function.
    """
    size = record.size - record.alignment_nops
    if any(place >= size for place in places_referred_to(record.relocs)):
        return record
    code, padding = record.raw_bytes[:size], record.raw_bytes[size:]
    insns = get_adapter(record.arch).disasm(padding)
    if not padding or any(insn.mnemonic != "nop" for insn in insns):
        return record
    encoded = base64.b64encode(code).decode("ascii")
    return dataclasses.replace(record, size=len(code), raw_bytes_b64=encoded, alignment_nops=0)


def verify_slice(
    target: SliceRecord, compiled: SliceRecord, *, arch_adapter: ArchAdapter | None = None,
    sides: TargetSides | None = None,
) -> VerifyReport:  # fmt: skip
    """Compare two function slices. `verified` means every byte and every reference is the same.

    MSVC 6 fills each COMDAT up with `nop`s, and a target split from a linked file may lack them.
    So they are left out where the sizes differ; anything else at the end, `int3` too, is compared.
    Give the same `sides` with every candidate for a target, so that it is decoded only once.
    """
    started = time.perf_counter()
    if target.size != compiled.size:
        target, compiled = _without_alignment(target), _without_alignment(compiled)
    same_arch = target.arch == compiled.arch
    ours = sides.get(target) if sides is not None else None
    if ours is None:
        ours = _Side(target, arch_adapter or get_adapter(target.arch))
        if sides is not None:
            sides[target] = ours
    adapter = arch_adapter if arch_adapter and same_arch else get_adapter(compiled.arch)
    theirs = _Side(compiled, adapter)
    same_bytes = same_arch and ours.masked == theirs.masked
    found = _compare_references(ours, theirs)
    exact_bytes = same_bytes and not found.wrong_register
    exact_relocs = same_arch and not found.messages
    verified = exact_bytes and exact_relocs
    details: dict[str, Any] = {"match_ratio": 1.0}
    if not verified:
        details = _explain(ours, theirs, found, same_arch, same_bytes)
    return VerifyReport(
        build_id=target.build_id,
        symbol_id=target.symbol_id,
        exact_bytes=exact_bytes,
        exact_relocs=exact_relocs,
        verified=verified,
        compiled_size=compiled.size,
        target_size=target.size,
        elapsed_ms=(time.perf_counter() - started) * 1000,
        **details,
    )


def _explain(
    ours: _Side, theirs: _Side, found: _Findings, same_arch: bool, same_bytes: bool
) -> dict[str, Any]:
    """The fields of the report that describe a mismatch."""
    alignment = align(ours.listing, theirs.listing, same_arch, same_bytes)
    if alignment.moved is not None:
        found = _compare_references(ours, theirs, alignment.moved)
    alignment.mark(found.target_offsets, found.compiled_offsets)
    frames = ours.frame, theirs.frame
    frame_delta = frames[1].stack_size - frames[0].stack_size
    saved = _saved_register_diff(frames[0].saved_regs, frames[1].saved_regs)
    shapes = {
        "arch": not same_arch,
        "size": ours.record.size != theirs.record.size,
        "frame": frame_delta != 0,
        "saved-regs": bool(saved),
        "reloc": bool(found.messages),
    }
    messages = found.messages
    if not same_arch:
        note = f"compiled for {theirs.record.arch}, target is {ours.record.arch}"
        messages = [note, *messages]
    return {
        "match_ratio": alignment.ratio,
        "frame_delta": frame_delta,
        "saved_reg_diff": saved,
        "reloc_mismatches": tuple(messages),
        "diff_shapes": (*(name for name, seen in shapes.items() if seen), *alignment.shapes),
        "diff_lines": diff_lines(alignment),
    }


def verify_object_against_target(
    target: ObjectUnit | BinaryImage | LinkedTarget | SliceRecord,
    compiled: ObjectUnit,
    symbol: str,
    *,
    target_symbol: str | None = None,
    va: int | None = None,
    size: int | None = None,
    sides: TargetSides | None = None,
) -> VerifyReport:
    """Slice `symbol` from both files and compare. The time includes the slicing.

    A linked target may need `va` and `size`. Prepare a LinkedTarget when checking many functions
    of one image.
    """
    started = time.perf_counter()
    ours = compiled.slice_symbol(symbol)
    if isinstance(target, SliceRecord):
        wanted = target
    elif isinstance(target, ObjectUnit):
        wanted = target.slice_symbol(target_symbol or symbol)
    else:
        linked = LinkedTarget(target) if isinstance(target, BinaryImage) else target
        named = dataclasses.replace(ours, symbol_id=target_symbol or symbol)
        wanted = linked.slice_for(named, va=va, size=size)
    report = verify_slice(wanted, ours, sides=sides)
    return dataclasses.replace(report, elapsed_ms=(time.perf_counter() - started) * 1000)
