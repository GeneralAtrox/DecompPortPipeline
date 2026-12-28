"""Synthetic constant-pool binding and source policy checks for 32-bit Mode C objects."""
from __future__ import annotations

import base64
from collections.abc import Mapping

from core.worker.policy import STRICT, SourcePolicy, policy_refusal
from core.worker.sandbox_guard import MAX_WORK_BYTES, source_escape
from formats import load_object
from modes.mode_c.mips import linked_mips
from modes.mode_c.oracle import CandidateError, OracleError
from modes.mode_c.x86 import MASK

ARCHES = {
    "x86_32": "i386",
    "mips32": "mips32le",
    "r5900": "mips32le",
    "mips_32_le": "mips32le",
    "mips_r5900": "mips32le",
}
POOL_BASE = 0x6E000000
POOL_LIMIT = 0x70000000


def check_mode_c_source(source: str, policy: SourcePolicy = STRICT) -> None:
    """Reject clean-room/path escapes and disallowed directives/asm before Mode C compiles."""
    raw = source.encode("utf-8")
    if len(raw) > MAX_WORK_BYTES:
        raise CandidateError(f"source exceeds {MAX_WORK_BYTES} bytes")
    if problem := source_escape(raw):
        raise CandidateError(problem)
    if problem := policy_refusal(raw, policy):
        raise CandidateError(problem)


class ConstPool:
    """Deterministic read-only constant allocator for compiler-emitted .rdata / .rodata literals."""

    def __init__(self, existing: Mapping[int, bytes] | None = None) -> None:
        self._occupied = sorted(
            (base, base + max(len(data), 1)) for base, data in (existing or {}).items()
        )
        self._cursor = POOL_BASE
        self.regions: dict[int, bytes] = {}
        self._by_name: dict[str, tuple[int, bytes]] = {}

    def _next_aligned(self, size: int) -> int:
        span = max(size, 1)
        addr = (self._cursor + 15) & ~15
        while True:
            end = addr + span
            if end > POOL_LIMIT:
                raise OracleError("Mode C constant pool exhausted")
            conflict = next((hi for lo, hi in self._occupied if addr < hi and end > lo), None)
            if conflict is None:
                self._cursor = end
                self._occupied.append((addr, end))
                return addr
            addr = (conflict + 15) & ~15

    def alloc(self, name: str, data: bytes) -> int:
        if prev := self._by_name.get(name):
            addr, old = prev
            if old != data:
                raise OracleError(f"conflicting constant bytes for {name}")
            return addr
        addr = self._next_aligned(len(data))
        self.regions[addr] = data
        self._by_name[name] = (addr, data)
        return addr


def bind_object(
    path,
    symbol: str,
    arch: str,
    va: int,
    names: Mapping[str, int],
    gp: int,
    regions: Mapping[int, bytes] | None = None,
    *,
    allow_pool: bool = True,
) -> tuple[bytes, dict[int, bytes]]:
    """Bind a compiled object slice, auto-pooling compiler-emitted constants when allowed."""
    record = load_object(path).slice_symbol(symbol)
    if ARCHES.get(record.arch) != ARCHES[arch]:
        raise OracleError(f"object architecture {record.arch} differs from {arch}")
    bound_names = dict(names)
    known_regions = dict(regions) if regions is not None else {}
    pool = ConstPool(known_regions)
    for site in record.relocs:
        if site.target_kind == "self":
            bound_names[site.target_name] = va
            continue
        if site.target_kind == "const" and site.target_const_bytes_b64 and not site.target_relocs:
            expected = base64.b64decode(site.target_const_bytes_b64, validate=True)
            if site.target_name in bound_names and regions is not None:
                addr = bound_names[site.target_name]
                if known_regions.get(addr) != expected:
                    raise OracleError(f"wrong bytes for {site.target_name}")
            elif allow_pool:
                bound_names[site.target_name] = pool.alloc(site.target_name, expected)
            else:
                raise OracleError(f"cannot bind const relocation for {site.target_name}")
            continue
        if site.target_kind not in ("extern", "function", "bss", "data") or site.target_const_bytes_b64:
            raise OracleError(f"cannot bind {site.target_kind} relocation for {site.target_name}")
    if arch != "x86_32":
        return linked_mips(record.raw_bytes, va, record.relocs, bound_names, gp), pool.regions
    data, used = bytearray(record.raw_bytes), set()
    for site in record.relocs:
        at = site.offset
        if (
            site.target_name not in bound_names
            or not 0 <= at <= len(data) - 4
            or used.intersection(range(at, at + 4))
        ):
            raise OracleError(f"invalid/unresolved {site.kind} {site.target_name} at +{at:#x}")
        used.update(range(at, at + 4))
        value = bound_names[site.target_name] + site.addend
        if site.kind == "IMAGE_REL_I386_REL32":
            value -= va + at + 4
        elif site.kind != "IMAGE_REL_I386_DIR32":
            raise OracleError(f"unsupported {site.kind}")
        data[at : at + 4] = (value & MASK).to_bytes(4, "little")
    return bytes(data), pool.regions
