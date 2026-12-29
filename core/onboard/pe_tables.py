"""Generic external PE analysis tables for clean-room indexed onboarding and typed starters."""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from pathlib import Path

from core.codec import require
from core.filelock import read_json

PE_TABLE_KEYS = frozenset({
    "starts", "signatures", "returns", "inventory",
    "abi_reconciliation", "rtti_classes", "vtable_slots",
    "globals", "function_signatures", "section_map", "symbols_txt",
})
_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]+$|^\d+$")


@dataclass(frozen=True)
class PeTables:
    """Optional read-only PE context tables used only as unverified starter hints."""

    withdrawn_vas: frozenset[int] = frozenset()
    rtti_sizes: dict[str, int] = field(default_factory=dict)
    rtti_bases: dict[str, tuple[tuple[str, int], ...]] = field(default_factory=dict)
    vtable_slots: dict[tuple[str, int], str] = field(default_factory=dict)
    globals_by_va: dict[int, tuple[str, str, int]] = field(default_factory=dict)
    fn_sigs_by_va: dict[int, tuple[str, str, int, str, str]] = field(default_factory=dict)
    global_owners: dict[int, tuple[str, str]] = field(default_factory=dict)
    fn_names_by_va: dict[int, str] = field(default_factory=dict)


def _tsv_rows(path: Path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        require(bool(reader.fieldnames), f"empty TSV {path}")
        for row in reader:
            if None in row or None in row.values():
                continue
            yield row


def _int(text: str | None) -> int | None:
    if not text:
        return None
    s = text.strip()
    if not _ADDR_RE.match(s):
        return None
    return int(s, 0)


def _load_abi_exclusions(path: Path) -> frozenset[int]:
    """Addresses whose tentative signature was excluded during ABI reconciliation."""
    out: set[int] = set()
    for row in _tsv_rows(path):
        if row.get("record_group") == "discrepancy":
            va = _int(row.get("fn_va"))
            if va is not None:
                out.add(va)
    return frozenset(out)


def _load_rtti(path: Path) -> tuple[dict[str, int], dict[str, tuple[tuple[str, int], ...]]]:
    sizes: dict[str, int] = {}
    bases: dict[str, tuple[tuple[str, int], ...]] = {}
    rtti_to_cpp: dict[str, str] = {}
    raw_bases: list[tuple[str, str]] = []
    for row in _tsv_rows(path):
        cpp = (row.get("cpp_name") or "").strip()
        rtti = (row.get("rtti_name") or "").strip()
        if not cpp:
            continue
        if rtti:
            rtti_to_cpp[rtti] = cpp
        sz = _int(row.get("sizeof_exact")) or _int(row.get("sizeof_min"))
        if sz and sz > 0:
            sizes[cpp] = sz
        if bstr := (row.get("direct_bases_offsets") or "").strip():
            raw_bases.append((cpp, bstr))
    for cpp, bstr in raw_bases:
        parsed: list[tuple[str, int]] = []
        for item in bstr.split("|"):
            item = item.strip()
            if "@" not in item:
                continue
            rname, _, off_s = item.rpartition("@")
            off = _int(off_s)
            if off is not None:
                parsed.append((rtti_to_cpp.get(rname.strip(), rname.strip()), off))
        if parsed:
            bases[cpp] = tuple(parsed)
    return sizes, bases


def _load_vtable_slots(path: Path, rtti_map: dict[str, str]) -> dict[tuple[str, int], str]:
    slots: dict[tuple[str, int], str] = {}
    for row in _tsv_rows(path):
        owner = (row.get("owner_rtti") or "").strip()
        idx = _int(row.get("slot_index"))
        dem = (row.get("mac_demangled") or "").strip()
        if not owner or idx is None or not dem:
            continue
        cpp = rtti_map.get(owner)
        if not cpp:
            # `.?AVFoo@@` -> `Foo`
            m = re.match(r"^\.\?A[VU]([^@]+)@@$", owner)
            cpp = m[1] if m else owner
        slots.setdefault((cpp, idx * 4), dem)
    return slots


def _load_globals(path: Path) -> tuple[dict[int, tuple[str, str, int]], dict[int, tuple[str, str]]]:
    out: dict[int, tuple[str, str, int]] = {}
    owners: dict[int, tuple[str, str]] = {}
    for row in _tsv_rows(path):
        va = _int(row.get("global_va"))
        if va is None:
            continue
        name = (row.get("proposed_name") or "").strip()
        hint = (row.get("cpp_type_hint") or "").strip()
        size = _int(row.get("size")) or 4
        out[va] = (name, hint, size)
        owners[va] = ((row.get("owner_class_or_ns") or "").strip(), (row.get("scope_kind") or "").strip())
    return out, owners


def _load_fn_names(path: Path, withdrawn: frozenset[int]) -> dict[int, str]:
    out: dict[int, str] = {}
    for row in _tsv_rows(path):
        va = _int(row.get("address"))
        if va is None or va in withdrawn:
            continue
        dem = (row.get("demangled") or "").strip()
        if dem and ";" not in dem:
            out[va] = dem
    return out


def _load_fn_sigs(path: Path) -> dict[int, tuple[str, str, int, str, str]]:
    out: dict[int, tuple[str, str, int, str, str]] = {}
    for row in _tsv_rows(path):
        va = _int(row.get("fn_va"))
        if va is None:
            continue
        cc = (row.get("call_conv") or "").strip()
        is_free = (row.get("is_static_or_free") or "").strip()
        pop = _int(row.get("ret_pop_bytes")) or 0
        ret = (row.get("return_kind") or "").strip()
        proto = (row.get("c_prototype_reconstructed") or "").strip()
        out[va] = (cc, is_free, pop, ret, proto)
    return out


def load_pe_context(files: dict[str, Path]) -> PeTables:
    withdrawn = _load_abi_exclusions(files["abi_reconciliation"]) if "abi_reconciliation" in files else frozenset()
    rtti_sizes: dict[str, int] = {}
    rtti_bases: dict[str, tuple[tuple[str, int], ...]] = {}
    rtti_map: dict[str, str] = {}
    if "rtti_classes" in files:
        rtti_sizes, rtti_bases = _load_rtti(files["rtti_classes"])
        for row in _tsv_rows(files["rtti_classes"]):
            if row.get("rtti_name") and row.get("cpp_name"):
                rtti_map[row["rtti_name"].strip()] = row["cpp_name"].strip()
    vslots = _load_vtable_slots(files["vtable_slots"], rtti_map) if "vtable_slots" in files else {}
    globs, owners = _load_globals(files["globals"]) if "globals" in files else ({}, {})
    fsigs = _load_fn_sigs(files["function_signatures"]) if "function_signatures" in files else {}
    fnames = _load_fn_names(files["signatures"], withdrawn) if "signatures" in files else {}
    return PeTables(withdrawn, rtti_sizes, rtti_bases, vslots, globs, fsigs, owners, fnames)


def _image_base(image) -> int:
    if hasattr(image, "image_base") and image.image_base:
        return int(image.image_base)
    if image.sections:
        # PE sections start at image_base + 0x1000
        return min(s.va for s in image.sections) & ~0xFFFF
    return 0x10000000


def _from_section_map(path: Path, image, withdrawn: frozenset[int]) -> dict[int, dict]:
    base = _image_base(image)
    found: dict[int, dict] = {}
    for row in _tsv_rows(path):
        if row.get("kind") != "function body":
            continue
        rva = _int(row.get("start_rva"))
        size = _int(row.get("size"))
        if rva is None or not size or size <= 0:
            continue
        va = base + rva
        if va in withdrawn or va in found:
            continue
        role = (row.get("symbol_or_role") or "").strip()
        band = (row.get("owner_band") or "module").strip()
        unit = re.sub(r"[^A-Za-z0-9_]+", "_", band).strip("_") or "module"
        found[va] = dict(
            name=f"WinBody_{va:08X}", size=size, unit=unit, prior=False,
            signature=role, hint=f"Section map ({row.get('grade', 'likely')}): {role or hex(va)}",
        )
    return found


def load_cleanroom_pe(files: dict[str, Path], image) -> tuple[dict[int, dict], PeTables]:
    """Build indexed PE rows from clean-room Wave 3/4 tables without requiring prior inventories."""
    ctx = load_pe_context(files)
    if "section_map" in files and "signatures" not in files:
        return _from_section_map(files["section_map"], image, ctx.withdrawn_vas), ctx
    require("signatures" in files, "PE function_inputs requires 'signatures' or 'section_map'")
    starts = {}
    if "starts" in files:
        for row in _tsv_rows(files["starts"]):
            va, sz = _int(row.get("address")), _int(row.get("size"))
            if va is not None and sz:
                starts[va] = row
    checks = set()
    if "returns" in files:
        for row in _tsv_rows(files["returns"]):
            va = _int(row.get("address"))
            if va is not None:
                checks.add(va)
    inventory = read_json(files["inventory"]) if "inventory" in files else None
    found: dict[int, dict] = {}
    for row in _tsv_rows(files["signatures"]):
        va, size = _int(row.get("address")), _int(row.get("size"))
        if va is None or not size or size <= 0:
            continue
        if va in ctx.withdrawn_vas or va in checks:
            continue
        if row.get("kind") and row["kind"] != "game":
            continue
        if starts:
            st = starts.get(va)
            if not st or st.get("grade") != "proven" or st.get("kind") != "function":
                continue
        prior = False
        if inventory is not None:
            state = inventory.get(hex(va))
            if not isinstance(state, str):
                continue
            if state in ("binary-renderware", "excluded-range", "end mismatch") or state.startswith("candidate"):
                continue
            prior = state == "baseline-source" or state.startswith("verified")
        sig = (row.get("demangled") or "").strip()
        unit = sig.partition("(")[0].rpartition("::")[0] or "global"
        found[va] = dict(
            name=f"WinBody_{va:08X}", size=size, unit=unit, prior=prior, signature=sig,
            hint=f"Signature hint ({row.get('grade', 'likely')}, ABI unverified): {sig}",
        )
    return found, ctx
