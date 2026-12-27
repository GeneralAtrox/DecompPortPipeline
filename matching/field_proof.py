"""Relocation extent checks and independent proof of ARM and MIPS addresses in linked slices."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

from arch import ArchAdapter, get_adapter, mips
from arch.arm import ARM, BRANCHES, THUMB
from arch.arm64 import Arm64Adapter
from core.schema import RelocSite, SliceRecord
from formats.base import bad_site_offsets
from matching.address_proof import ABSOLUTE_KINDS, KnownSymbols
from matching.reloc_compare import stated_address

ARM_ARCHES = (ARM, THUMB, Arm64Adapter.name)
PROOF_ARCHES = (*ARM_ARCHES, *mips.PROFILES, mips.BIG)
PREL = "R_AARCH64_PREL32"


def checked(
    adapter: ArchAdapter, code: bytes, sites: Sequence[RelocSite], va: int, linked: bool, data: bool
) -> Sequence[RelocSite]:
    if not sites:
        return sites
    if not data:
        sites = adapter.checked_sites(code, sites, linked=linked, base_va=va)
    strict = adapter.name in PROOF_ARCHES
    if not strict and not any(s.kind.startswith("R_") for s in sites):
        return sites
    bad = bad_site_offsets(adapter, sites, len(code), va)
    if data and strict:
        bad.update(s.offset for s in sites if s.kind not in ABSOLUTE_KINDS and s.kind != PREL)
    if not bad:
        return sites
    return tuple(replace(s, target_kind="invalid", target_name="invalid relocation site")
                 if s.offset in bad else s for s in sites)


def linked_addresses(
    adapter: ArchAdapter, code: bytes, sites: Sequence[RelocSite], va: int, data: bool,
    gp: int | None = None,
) -> dict[int, int]:
    """Reconstruct actual destinations, never taking them from the candidate's symbol names."""
    found = {}
    if not data:
        found = {f.offset: f.target for f in adapter.pcrel_fields(code, va, sites, linked=True)}
        if isinstance(adapter, Arm64Adapter):
            found.update(adapter.addresses(code, sites, va))
        elif isinstance(adapter, mips.MipsAdapter):
            found.update(adapter.addresses(code, sites, gp, va))
    order = "big" if adapter.name == mips.BIG else "little"
    for s in sites:
        if s.kind in ABSOLUTE_KINDS or s.kind == PREL:
            width = len(adapter.reloc_field(s.kind, s.offset)[1])
            raw = code[s.offset:s.offset + width]
            address = int.from_bytes(raw, order, signed=s.kind == PREL)
            if s.kind == PREL:
                address = (address + va + s.offset) & ((1 << 64) - 1)
            found[s.offset] = address
    return found


def _arm_relocs(target: SliceRecord, compiled: SliceRecord, known: KnownSymbols | None) -> list[RelocSite]:
    """Local branches assembled without a relocation must still compare byte for byte.

    Only omit a decoded site after rechecking its destination and mode, including on replay.
    """
    offsets = {s.offset for s in compiled.relocs}
    local = set()
    for site in target.relocs:
        if site.offset in offsets or site.kind not in BRANCHES or site.target_thumb is None:
            continue
        if site.target_kind == "address" and site.symbol_va is None:
            address = stated_address(site.target_name)
            if address is not None and target.va <= address < target.va + target.size:
                local.add(site.offset)
    if not local:
        return list(target.relocs)
    proven = verified_sites(get_adapter(target.arch), target, target.raw_bytes, known)
    return [s for s, checked_site in zip(target.relocs, proven)
            if s.offset not in local or checked_site.target_kind == "invalid"]


def direct_target(
    target: SliceRecord, compiled: SliceRecord, known: KnownSymbols | None
) -> SliceRecord:
    """Borrow missing relocation locations in a stripped slice, then prove each address.

    Keep any explicit target evidence. Automatically decoded numeric branch destinations
    can be named when an independent symbol table agrees with their value.
    """
    if target.arch in (*mips.PROFILES, mips.BIG) and known and "_gp" in known:
        bases = {p[0] for p in known["_gp"]}
        if target.gp_base is not None:
            bases.add(target.gp_base)
        target = replace(target, gp_base=mips.gp_evidence(bases))
    if compiled.linked or target.size != compiled.size:
        return target
    rows = _arm_relocs(target, compiled, known) if target.arch in (ARM, THUMB) else list(target.relocs)
    if not compiled.relocs:
        return replace(target, relocs=tuple(rows)) if len(rows) != len(target.relocs) else target
    by_offset = {s.offset: i for i, s in enumerate(rows)}
    for site in compiled.relocs:
        if site.target_const_bytes is not None or site.target_kind not in (
            "extern", "function", "address", "self", "symbol", "absolute"
        ):
            continue
        index = by_offset.get(site.offset)
        if index is None:
            rows.append(replace(site, symbol_va=None, target_thumb=None))
        else:
            found = rows[index]
            if found.kind != site.kind or found.target_kind != "address" or found.symbol_va is not None:
                continue
            address = stated_address(found.target_name)
            bases = {p[0] for p in (known or {}).get(site.target_name, ())}
            if site.target_kind == "self" and found.target_thumb is not None:
                bases.add(target.va)
            if address is not None and bases == {address + found.addend - site.addend}:
                rows[index] = replace(site, symbol_va=None, target_thumb=found.target_thumb)
    return replace(target, relocs=tuple(sorted(rows, key=lambda s: s.offset)))


def verified_sites(
    adapter: ArchAdapter, record: SliceRecord, code: bytes, known: KnownSymbols | None
) -> Sequence[RelocSite]:
    """A linked record can be replayed from JSON. A name alone cannot justify masking its bits."""
    sites = checked(adapter, code, record.relocs, record.va, record.linked, not record.executable)
    if not sites or not record.linked or adapter.name not in PROOF_ARCHES:
        return sites
    addresses = linked_addresses(adapter, code, sites, record.va, not record.executable, record.gp_base)
    wrap = (1 << (64 if isinstance(adapter, Arm64Adapter) else 32)) - 1
    result = []
    for s in sites:
        bases = {p[0] for p in (known or {}).get(s.target_name, ())}
        bases.update(v for v in (s.symbol_va, stated_address(s.target_name)) if v is not None)
        if s.target_kind == "self":
            bases.add(record.va)
        if len(bases) != 1 or addresses.get(s.offset) != (bases.pop() + s.addend) & wrap:
            s = replace(s, target_kind="invalid", target_name="unproven linked address")
        result.append(s)
    return tuple(result)
