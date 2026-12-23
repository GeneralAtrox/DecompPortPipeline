"""Builds in which one function is the same, proven by its code and by what it refers to."""
from __future__ import annotations

import base64
import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable, Mapping

from arch import get_adapter
from core.schema import RelocSite, SliceRecord
from matching.linked_target import SMALL_DATA_KIND
from matching.reloc_compare import (
    is_compiler_made,
    is_real_name,
    is_writable_literal,
    normal_kind,
)


@dataclass(frozen=True)
class TwinCluster:
    """Builds in which one function has the same code and refers to the same things (Class I)."""

    symbol_id: str
    digest: str
    members: tuple[SliceRecord, ...]

    @property
    def build_ids(self) -> tuple[str, ...]:
        return tuple(member.build_id for member in self.members)


def cluster_twins(slices_by_build: Mapping[str, Iterable[SliceRecord]]) -> list[TwinCluster]:
    """Group each function's slices by identical content, largest cluster first.

    A function with one cluster is the same in every build that has it, so one source matches them
    all. Functions belong together by `symbol_id`: small ones such as `return 0` are too alike to
    be paired by content.
    """
    groups: dict[tuple[str, str], list[SliceRecord]] = defaultdict(list)
    for build_id, records in slices_by_build.items():
        seen = set()
        for record in records:
            if record.build_id != build_id:
                raise ValueError(f"{record.symbol_id} is from {record.build_id}, not {build_id}")
            if record.symbol_id in seen:
                raise ValueError(f"{build_id} has two slices of {record.symbol_id}")
            seen.add(record.symbol_id)
            groups[record.symbol_id, twin_digest(record)].append(record)
    clusters = [TwinCluster(*key, tuple(members)) for key, members in groups.items()]
    return sorted(clusters, key=lambda c: (c.symbol_id, -len(c.members), c.build_ids))


def twin_digest(record: SliceRecord) -> str:
    """Equal for two builds only if it is proven that the function is the same in both."""
    adapter = get_adapter(record.arch)
    numbers: dict[str, int] = {}  # compiler-made names, numbered by first use

    def facts(site: RelocSite) -> list:
        start = adapter.reloc_field(site.kind, site.offset)[0]
        found = [start, normal_kind(site.kind), site.addend]
        if site.target_kind == "self":
            return [*found, "self"]
        content, name = site.target_const_bytes_b64, site.target_name
        nested = [facts(inner) for inner in site.target_relocs]
        if is_real_name(name) and site.target_kind not in ("outside", "address"):
            return [*found, "name", name, content, nested]
        literal = site.target_kind != "data" or is_writable_literal(name)
        if content and is_compiler_made(name) and literal:
            return [*found, "content", numbers.setdefault(name, len(numbers)), content, nested]
        # An address says nothing about another build, so this one stays on its own.
        return [*found, "only in", record.build_id, name, content, nested]

    code = record.raw_bytes
    registers = [
        code[(site.offset & ~3) + 1] & 31 for site in record.relocs if site.kind == SMALL_DATA_KIND
    ]
    masked = base64.b64encode(adapter.mask_relocs(code, record.relocs)).decode("ascii")
    parts = [record.arch, masked, registers, [facts(site) for site in record.relocs]]
    return hashlib.sha256(json.dumps(parts).encode("utf-8")).hexdigest()
