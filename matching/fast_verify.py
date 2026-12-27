"""Verify field compatibility, masked bytes and references before aligning mismatches."""
from __future__ import annotations

import base64
import dataclasses
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from functools import cached_property
from typing import Any

from arch import ArchAdapter, get_adapter
from arch.base import FrameInfo, PcRelField
from arch.sh import ShAdapter, placement_errors
from core.schema import FastVerifyResult, RelocSite, SliceRecord
from formats import BinaryImage, ObjectUnit
from formats.base import covered_bytes, places_referred_to
from matching.address_proof import KnownSymbols, object_resolver
from matching.alignment import Alignment, Listing, MismatchClass, align, diff_lines
from matching.linked_target import SMALL_DATA_KIND, SMALL_DATA_REGISTERS, LinkedTarget, small_data_register
from matching.mismatch import semantic_excess
from matching.reloc_compare import RelocComparer, stated_address

UNRESOLVED = "unresolved"  # `LinkedTarget`'s name for a field that gives no address
MAX_NOTES = 8


@dataclass(frozen=True)
class VerifyReport(FastVerifyResult):
    """From `shifted_at` onward only the listing reads references at their moved locations."""

    diff_lines: tuple[str, ...] = ()
    shifted_at: int | None = None
    mismatch_class: MismatchClass | None = None
    sem_excess: int = 0


class _Side:
    """One function with its linker-written fields zeroed."""

    def __init__(
        self, record: SliceRecord, adapter: ArchAdapter, *, is_code: bool, known: KnownSymbols | None = None
    ) -> None:
        self.record, self.adapter, self.known = record, adapter, known
        self.relocs = record.relocs
        self.code = record.raw_bytes
        if isinstance(adapter, ShAdapter):
            resolve = stated_address if record.linked else object_resolver(record, known)
            self.relocs = adapter.checked_sites(self.code, record.va, self.relocs, is_code, resolve=resolve)
        elif is_code and self.relocs:
            self.relocs = adapter.checked_sites(
                self.code, self.relocs, linked=record.linked, base_va=record.va)
        self.masked = self._without_fields(self.code)

    def _without_fields(self, code: bytes) -> bytes:
        sites = self.relocs
        if self.adapter.name in ("ppc_64_be", "x86_64", "mips_32_le"):
            sites = tuple(s for s in sites if s.target_kind != "invalid")
        masked = bytearray(self.adapter.mask_relocs(code, sites))
        for site in sites:
            if site.kind == SMALL_DATA_KIND:  # rA is the linker's too; _register_problem checks it
                masked[(site.offset & ~3) + 1] &= ~31 & 0xFF
        return bytes(masked)

    @cached_property
    def kept_bits(self) -> bytes:
        """Ones for each bit that no relocation writes."""
        return self._without_fields(b"\xff" * len(self.code))

    def field_start(self, site: RelocSite) -> int:
        return self.adapter.reloc_field(site.kind, site.offset)[0]

    @cached_property
    def fields(self) -> list[PcRelField]:
        if not self.record.executable:
            return []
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
        leaving = [field for field in self.fields if not field.inside(va, size)]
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
    if actual in (0, wanted) and (wanted in SMALL_DATA_REGISTERS or wanted == 0 and not target.record.linked):
        return None
    return f"small-data base register is r{actual}, target has r{wanted}"


# The target with its references read at the relocations of the given record.
Probe = Callable[[SliceRecord], SliceRecord]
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
    by_start = {s.offset & ~3: s for s in theirs if s.kind == SMALL_DATA_KIND}
    for one in ours:
        other = by_start.get(target_place(one.offset & ~3)) if one.kind == SMALL_DATA_KIND else None
        if other and (reason := _register_problem(target, compiled, one, other)):
            found.add(reason, one.offset, other.offset)
            found.wrong_register = True

    functions = target.record, compiled.record
    comparer = RelocComparer(target.adapter, compiled.adapter, functions, compiled.known)
    for one, other, reason in comparer.compare(ours, theirs, target_place):
        found.add(reason, one and one.offset, other and other.offset)

    for offset, distance in compiled.references_without_reloc():
        found.add(f"branch to {distance:+#x} has no relocation", None, offset)
    if isinstance(compiled.adapter, ShAdapter) and compiled.record.arch == target.record.arch:
        for at, reason in placement_errors(target.record, target.fields, compiled.record, compiled.fields):
            found.add(reason, at, at)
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
    sides: TargetSides | None = None, probe: Probe | None = None,
    known_symbols: KnownSymbols | None = None,
) -> VerifyReport:  # fmt: skip
    """Compare two slices, ignoring only alignment nops when sizes differ.
    Cache targets in `sides`. The moved-code `probe` affects only the listing."""
    started = time.perf_counter()
    if target.size != compiled.size:
        target, compiled = _without_alignment(target), _without_alignment(compiled)
    same_arch = target.arch == compiled.arch or get_adapter(target.arch) is get_adapter(compiled.arch)
    known = None if target.linked else known_symbols
    if known and target.arch in ("sh2_be", "sh4_le"):
        sides = None  # SuperH branch reachability depends on the map as well as the target.
    ours = sides.get(target) if sides is not None else None
    if ours is None:
        ours = _Side(target, arch_adapter or get_adapter(target.arch), is_code=target.executable, known=known)
        if sides is not None:
            sides[target] = ours
    adapter = arch_adapter if arch_adapter and same_arch else get_adapter(compiled.arch)
    theirs = _Side(compiled, adapter, is_code=compiled.executable, known=known)
    same_bytes = same_arch and ours.masked == theirs.masked
    found = _compare_references(ours, theirs)
    exact_bytes = same_bytes and not found.wrong_register
    exact_relocs = same_arch and not found.messages
    verified = exact_bytes and exact_relocs
    details: dict[str, Any] = {"match_ratio": 1.0}
    if not verified:
        details = _explain(ours, theirs, found, same_arch, same_bytes, probe)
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


def _bare_listing(target: _Side, compiled: _Side) -> Listing:
    """A linked target as it is, with none of the references that were read at compiled places.

    An instruction that the compiled code has with a relocation, wherever that is, gets the same
    key: its field is left out here too. The final code alone does not say which fields those are.
    """
    patterns: dict[int, set[tuple[int, int]]] = defaultdict(set)
    whole = set()
    for insn in compiled.listing.insns:
        part = slice(insn.offset, insn.offset + insn.size)
        kept = compiled.kept_bits[part]
        if kept == b"\xff" * insn.size:
            whole.add(insn.raw_bytes)
        else:
            pair = int.from_bytes(kept), int.from_bytes(compiled.masked[part])
            patterns[insn.size].add(pair)
    record = dataclasses.replace(target.record, relocs=())
    bare = _Side(record, target.adapter, is_code=record.executable)
    inner = {
        field.offset for field in bare.fields if 0 < field.target - bare.record.va < bare.record.size
    }
    masked, relocated = bytearray(bare.code), set()
    for insn in target.listing.insns:
        part = range(insn.offset, insn.offset + insn.size)
        if insn.raw_bytes in whole or not inner.isdisjoint(part):
            continue
        value = int.from_bytes(insn.raw_bytes)
        for kept, wanted in patterns[insn.size]:
            if value & kept == wanted:
                masked[part.start : part.stop] = wanted.to_bytes(insn.size)
                relocated.update(part)
                break
    fields = [field for field in bare.fields if field.offset not in relocated]
    return Listing(bare.record, bare.adapter, bare.code, bytes(masked), fields)


def _shifted_view(
    target: _Side, compiled: _Side, probe: Probe | None
) -> tuple[Alignment, list[str], int] | None:
    """How a linked target lines up when its references are read where its own instructions are:
    the alignment, the references that differ in moved code, and where the first code moved. None
    if none did, since the target was then read at the right places to begin with."""
    alignment = align(_bare_listing(target, compiled), compiled.listing, True, False)
    distance: dict[int, int] = {}  # compiled offset -> how much further on it is in the target
    shifted_at = None
    for row in alignment.rows:
        one = None if row.target is None else alignment.target.insns[row.target]
        other = None if row.compiled is None else alignment.compiled.insns[row.compiled]
        if one and other and one.size == other.size:
            if one.offset != other.offset and shifted_at is None:
                shifted_at = min(one.offset, other.offset)
            if one.mnemonic == other.mnemonic:
                places = range(other.offset, other.offset + other.size)
                distance |= dict.fromkeys(places, one.offset - other.offset)
        elif shifted_at is None:
            shifted_at = (one or other).offset
    if shifted_at is None:
        return None
    counterparts, originals = {}, {}
    for site in compiled.relocs:
        step = distance.get(start := compiled.field_start(site))
        if step is not None and (probe or not step):
            counterparts[start + step] = dataclasses.replace(site, offset=site.offset + step)
            originals[start + step] = site
    read = target.record
    if probe:
        read = probe(dataclasses.replace(read, relocs=tuple(counterparts.values())))
    sites = [
        site for site in read.relocs
        if target.field_start(site) in counterparts and site.target_name != UNRESOLVED
    ]  # fmt: skip
    alignment.target.record = dataclasses.replace(target.record, relocs=tuple(sites))
    notes, differing = [], set()
    functions = target.record, compiled.record
    comparer = RelocComparer(target.adapter, compiled.adapter, functions)
    paired = [counterparts[place] for place in sorted(map(target.field_start, sites))]
    problems = [
        (one or other, reason) for one, other, reason in comparer.compare(sites, paired)
    ]
    for site in sites:
        original = originals[target.field_start(site)]
        if site.kind == original.kind == SMALL_DATA_KIND:
            if reason := _register_problem(target, compiled, site, original):
                problems.append((site, reason))
    for site, reason in problems:
        differing.add(site.offset)
        if site.offset >= shifted_at:
            notes.append(f"{site.offset:#06x}: {reason}")
    alignment.mark(differing, set())
    return alignment, notes[:MAX_NOTES], shifted_at


def _explain(
    ours: _Side, theirs: _Side, found: _Findings, same_arch: bool, same_bytes: bool,
    probe: Probe | None,
) -> dict[str, Any]:  # fmt: skip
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
    # The verdict's fields stay as they are; only what is shown is read again.
    shown, notes, shifted_at = alignment, [], None
    if ours.record.linked and same_arch and not same_bytes:
        if view := _shifted_view(ours, theirs, probe):
            shown, notes, shifted_at = view
    return {
        "match_ratio": alignment.ratio,
        "frame_delta": frame_delta,
        "saved_reg_diff": saved,
        "reloc_mismatches": tuple(messages),
        "diff_shapes": (*(name for name, seen in shapes.items() if seen), *alignment.shapes),
        "mismatch_class": shown.mismatch_class,
        "sem_excess": semantic_excess(shown) if same_arch and not same_bytes else 0,
        "diff_lines": diff_lines(shown, notes),
        "shifted_at": shifted_at,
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
    known_symbols: KnownSymbols | None = None,
) -> VerifyReport:
    """Slice `symbol` from both files and compare. The time includes the slicing."""
    started = time.perf_counter()
    probe = None
    ours = compiled.slice_symbol(symbol)
    if isinstance(target, SliceRecord):
        wanted = target
    elif isinstance(target, ObjectUnit):
        wanted = target.slice_symbol(target_symbol or symbol)
    else:
        linked = LinkedTarget(target) if isinstance(target, BinaryImage) else target
        named = dataclasses.replace(ours, symbol_id=target_symbol or symbol)
        wanted = linked.slice_for(named, va=va, size=size)

        def probe(record: SliceRecord) -> SliceRecord:
            return linked.slice_for(record, va=va, size=size)

    report = verify_slice(wanted, ours, sides=sides, probe=probe, known_symbols=known_symbols)
    return dataclasses.replace(report, elapsed_ms=(time.perf_counter() - started) * 1000)
