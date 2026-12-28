"""Per-module, RVA-keyed ordering hints. Shared resources are stored once as membership
lists, so one popular global doesn't turn into millions of pairwise edges.
"""
from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import asdict, dataclass, replace
from typing import Iterable, Mapping

from core.codec import require
from core.onboard.runtime_evidence import RuntimeEvidence
from symbols.neutral_names import neutral_name, split_name


@dataclass(frozen=True)
class FunctionNode:
    rva: int
    name: str
    size: int
    unit: str = ""
    owner: str = ""
    matched: bool = False
    branches: int = 0
    indirect_calls: int = 0
    data_xrefs: int = 0
    struct_offsets: int = 0
    calls: tuple[int, ...] = ()
    globals: tuple[int, ...] = ()
    vtables: tuple[int, ...] = ()
    indirect_slots: tuple[int, ...] = ()  # possible virtual slot indices used by this function
    hits: int = 0
    scenes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Rank:
    rva: int
    unlock_roi: float
    complexity_score: float
    combined_priority: float


def _member(name: str) -> tuple[str, str]:
    return split_name(neutral_name(name) or name.partition("(")[0])


def _lifecycle(node: FunctionNode) -> bool:
    _, method = _member(node.name)
    leaf = node.owner.rpartition("::")[2]
    return (bool(leaf) and method in (leaf, "~" + leaf)) or method.casefold() in {
        "{ctor}", "{dtor}", "init", "load", "save", "reset", "serialize", "deserialize",
    }


class FunctionMap:
    """Build from static records and vtable RVA -> ordered slot target RVAs.
    Membership via a sampled receiver does not establish that a call was virtual.
    Inferred dispatch requires a compatible slot. Keep observed callers separate.
    """

    def __init__(
        self, functions: Iterable[FunctionNode], *,
        vtables: Mapping[int, tuple[int, ...]] | None = None,
        table_owners: Mapping[int, str] | None = None,
        evidence: RuntimeEvidence | None = None, exe_sha256: str | None = None,
    ):
        if evidence is not None:
            require(exe_sha256 is not None and exe_sha256.lower() == evidence.exe_sha256,
                    "runtime evidence exe_sha256 mismatch")
        self.exe_sha256 = exe_sha256
        self.vtables = dict(vtables or {})
        self.table_owners = dict(table_owners or {})
        tables = defaultdict(set)
        by_owner = defaultdict(set)
        for table, owner in self.table_owners.items():
            by_owner[owner].add(table)
        for table, targets in self.vtables.items():
            for target in targets:
                tables[target].add(table)
        self.nodes: dict[int, FunctionNode] = {}
        self.clusters = defaultdict(set)
        self.direct_calls = set()
        self.inferred_calls = set()
        self.observed_calls = set()
        for node in sorted(functions, key=lambda f: f.rva):
            rva = node.rva
            require(rva not in self.nodes, f"duplicate function RVA {rva:#x}")
            owner = node.owner or _member(node.name)[0]
            receivers = tables[rva].union(node.vtables)
            scenes, hits = set(node.scenes), node.hits
            if evidence:
                if hot := evidence.hot_functions.get(rva):
                    hits = hot.hits
                    scenes.update(hot.scenes)
                    self.observed_calls.update((src, rva) for src in hot.callers)
                for sample in evidence.call_samples.get(rva, ()):
                    scenes.add(sample.scene)
                    if sample.this_vtable_rva is not None:
                        receivers.add(sample.this_vtable_rva)
            if not receivers and owner and len(by_owner[owner]) == 1:
                receivers.update(by_owner[owner])
            classes = {self.table_owners[t] for t in receivers if t in self.table_owners}
            if not owner and len(classes) == 1:
                owner = next(iter(classes))
            self.nodes[rva] = replace(
                node, owner=owner, vtables=tuple(sorted(receivers)), scenes=tuple(sorted(scenes)),
                hits=hits, calls=tuple(sorted(set(node.calls))), globals=tuple(sorted(set(node.globals))),
                indirect_slots=tuple(sorted(set(node.indirect_slots))),
            )
            if owner:
                self.clusters["struct", owner].add(rva)
            for address in node.globals:
                self.clusters["global", address].add(rva)
            for table in receivers:
                self.clusters["vtable", table].add(rva)
        self.observed_calls = {(s, t) for s, t in self.observed_calls if s in self.nodes}
        for rva, node in self.nodes.items():
            self.direct_calls.update((rva, t) for t in node.calls if t in self.nodes)
            for table in node.vtables:
                slots = self.vtables.get(table, ())
                for index in node.indirect_slots:
                    if 0 <= index < len(slots) and slots[index] in self.nodes:
                        self.inferred_calls.add((rva, slots[index]))

    def rank_functions(self) -> list[Rank]:
        return rank_functions(self)

    def to_json(self) -> dict:
        return {
            "schema_version": 1, "exe_sha256": self.exe_sha256,
            "nodes": [asdict(node) for node in self.nodes.values()],
            "direct_calls": sorted(self.direct_calls),
            "inferred_calls": sorted(self.inferred_calls),
            "observed_calls": sorted(self.observed_calls),
            "vtables": [{"rva": key, "owner": self.table_owners.get(key), "slots": slots}
                        for key, slots in sorted(self.vtables.items())],
            "clusters": [{"kind": kind, "key": key, "members": sorted(members)}
                         for (kind, key), members in sorted(self.clusters.items())],
            "ranking": [asdict(row) for row in self.rank_functions()],
        }


def rank_functions(graph: FunctionMap) -> list[Rank]:
    """Rank unmatched work first. Logarithms dampen ubiquitous globals, oversized
    classes and repetitive hits. Complexity is a cost per candidate, not a benefit.
    """
    active = {r for r, f in graph.nodes.items() if not f.matched}
    incoming, outgoing = defaultdict(set), defaultdict(set)
    for src, dst in graph.direct_calls | graph.inferred_calls | graph.observed_calls:
        if src != dst:
            if src in active:
                incoming[dst].add(src)
            if dst in active:
                outgoing[src].add(dst)
    # Largest group per kind avoids counting the same siblings for every base vtable.
    fanout = defaultdict(int)
    for (kind, _), members in graph.clusters.items():
        count = len(members & active)
        for rva in members:
            fanout[rva, kind] = max(fanout[rva, kind], count - int(rva in active))

    result = []
    for rva, node in graph.nodes.items():
        left, right = len(incoming[rva]), len(outgoing[rva])
        bridge = math.log2(1 + left + right) + math.log2(1 + min(left, right))
        siblings = max(fanout[rva, "struct"], fanout[rva, "vtable"])
        roi = (24 * _lifecycle(node) + 3 * math.log2(1 + siblings)
               + math.log2(1 + fanout[rva, "global"]) + 4 * bridge)
        density = (node.branches + 2 * node.indirect_calls + node.data_xrefs + node.struct_offsets)
        cost = math.log2(1 + node.size) + 32 * density / max(16, node.size)
        heat = math.log2(1 + node.hits) + 2 * math.log2(1 + len(node.scenes))
        result.append(Rank(rva, round(roi, 6), round(cost, 6), round(roi - cost + heat, 6)))
    return sorted(result, key=lambda row: (
        graph.nodes[row.rva].matched, -row.combined_priority, -row.unlock_roi, row.rva,
    ))
