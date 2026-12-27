"""Offline only: python -B -m tests.benchmark_function_map <answer-key-root>

Reorder previously matched functions as if all were still open. The mapper sees
only address-order IDs, anonymous class IDs, sizes, call edges and generic roles.
No game identities or bytes are emitted. Also score with the roles withheld.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from dataclasses import replace
from pathlib import Path

import capstone
import pefile

from symbols.function_map import FunctionMap, FunctionNode

_SYMBOL = re.compile(r"^(.*?) = \.text:(0x\w+); // type:function size:(0x\w+)", re.M)
_MEMBER = re.compile(r"^\?(?:(\?[01]|\?_[GE])|(\w+)@)([\w@]+?)@@")
_ROLES = {"init", "load", "save", "reset", "serialize", "deserialize"}


def _cohort(root: Path, config: Path) -> dict:
    report = json.loads((root / "build/BW1W120/report.json").read_bytes())
    matched = set()
    for unit in report["units"]:
        categories = unit.get("metadata", {}).get("progress_categories", ())
        if "dol" in categories and "sdk" not in categories:
            matched.update(f["name"] for f in unit.get("functions", ())
                           if f.get("fuzzy_match_percent") == 100)
    rows = _SYMBOL.findall((config / "symbols.txt").read_text(encoding="utf-8"))
    counts = Counter(name for name, _, _ in rows)
    owners, selected = {}, {}
    for name, address, size in rows:
        if counts[name] != 1 or name not in matched:
            continue
        owner, role = "", "other"
        if member := _MEMBER.match(name):
            owner = f"C{owners.setdefault(member[3], len(owners))}"
            if member[1]:
                role = "{ctor}" if member[1] == "?0" else "{dtor}"
            elif member[2].lower() in _ROLES:
                role = member[2].lower()
        selected[int(address, 16)] = (int(size, 16), owner, role)
    return selected


def _records(root: Path) -> list[FunctionNode]:
    config = root / "config/BW1W120"
    cohort = _cohort(root, config)
    ids = {va: i for i, va in enumerate(sorted(cohort))}
    digest = (config / "build.sha1").read_text().split()[0].lower()
    data = next(b for p in (root / "orig/BW1W120").glob("*.exe")
                if hashlib.sha1(b := p.read_bytes()).hexdigest() == digest)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    nodes = []
    with pefile.PE(data=data, fast_load=True) as pe:
        for va, (size, owner, role) in cohort.items():
            code = pe.get_data(va - pe.OPTIONAL_HEADER.ImageBase, size)
            targets = {int(op, 16) for _, _, mnemonic, op in decoder.disasm_lite(code, va)
                       if mnemonic == "call" and op.startswith("0x")}
            calls = tuple(ids[t] for t in targets if t in ids and t != va)
            nodes.append(FunctionNode(ids[va], role, size, owner=owner, calls=calls))
    return nodes


def benchmark(root: Path) -> dict:
    nodes = _records(root)
    callers = Counter(t for n in nodes for t in n.calls)
    groups = {
        "constructors": {n.rva for n in nodes if n.name == "{ctor}"},
        "serializers": {n.rva for n in nodes if n.name in {"load", "save", "serialize", "deserialize"}},
        "lifecycle": {n.rva for n in nodes if n.name != "other"},
        "hubs": {n.rva for n in nodes if callers[n.rva] >= 3 and len(n.calls) >= 3},
        "leaves": {n.rva for n in nodes if n.name == "other" and not n.calls and callers[n.rva] <= 1},
    }
    groups["unlockers"] = groups["lifecycle"] | groups["hubs"]
    owners = {n.rva: n.owner for n in nodes if n.owner}
    count = len(nodes) // 5

    def score(order):
        top = set(order[:count])
        return {key: len(top & values) for key, values in groups.items()} | {
            "class_coverage_5_10_20pct": [
                len({owners[i] for i in order[:len(nodes) // divisor] if i in owners})
                for divisor in (20, 10, 5)
            ]
        }

    def ranked(records):
        rows = FunctionMap(records).rank_functions()
        return [row.rva for row in sorted(rows, key=lambda r: (-r.unlock_roi, r.rva))]

    return {
        "functions": len(nodes), "top": count, "classes": len(set(owners.values())),
        "total": {k: len(v) for k, v in groups.items()},
        "address": score(list(range(len(nodes)))),
        "unlock_roi": score(ranked(nodes)),
        "roles_withheld": score(ranked(replace(n, name="other") for n in nodes)),
    }


if __name__ == "__main__":
    print(json.dumps(benchmark(Path(sys.argv[1])), indent=2))
