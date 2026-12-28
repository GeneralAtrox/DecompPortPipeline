"""Global layout evidence from already matched functions and ENTRY_FIRST link ordering."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class Reference:
    function: str
    symbol: str
    retail_disp_va: int
    compiled_sym_offset: int
    access_width: int = 1  # zero only for a proven one-past pointer
    part: str = ""


# Preserve unqualified keys for callers without overlays.
Symbol = str | tuple[str, str]
Address = int | tuple[str, int]


@dataclass(frozen=True)
class Consensus:
    # One vote per function per candidate, even for repeated accesses in a loop.
    votes: dict[tuple[Symbol, int], tuple[str, ...]]
    over_merged: dict[Symbol, tuple[int, ...]]
    over_split: dict[Address, tuple[str, ...]]
    bases: dict[Symbol, int]  # only unambiguous, non-overlapping candidates


def global_consensus(references: Iterable[Reference]) -> Consensus:
    """Contradictory bases suggest a merge. Overlapping proven spans suggest a split.

    Use only the extent witnessed by actual offsets. Adjacent objects may be
    unrelated. These are diagnostics, never authority to rewrite a relocation.
    """
    voters = defaultdict(set)
    candidates = defaultdict(set)
    ends = {}
    for ref in references:
        base = ref.retail_disp_va - ref.compiled_sym_offset
        if not ref.symbol or not ref.function or not 0 <= base <= ref.retail_disp_va <= 0xFFFFFFFF:
            raise ValueError("invalid 32-bit global reference")
        end = ref.retail_disp_va + ref.access_width
        if type(ref.access_width) is not int or ref.access_width < 0 or end > 2**32 or not isinstance(ref.part, str):
            raise ValueError("invalid global span")
        symbol = (ref.part, ref.symbol) if ref.part else ref.symbol
        voters[symbol, base].add(ref.function)
        candidates[symbol].add(base)
        key = ref.part, base, ref.symbol
        ends[key] = max(ends.get(key, base), end)

    merged = {s: tuple(sorted(b)) for s, b in candidates.items() if len(b) > 1}
    active = {}
    split = {}
    bases = {}
    previous = None
    for (part, base, name), end in sorted(ends.items()):
        if part != previous:
            active.clear()
            previous = part
        if end == base:
            continue
        active = {s: last for s, last in active.items() if last > base}
        active[name] = max(active.get(name, base), end)
        symbol = (part, name) if part else name
        if len(active) > 1:
            split[(part, base) if part else base] = tuple(sorted(active))
            for other in active:
                bases.pop((part, other) if part else other, None)
        elif symbol not in merged and len(voters[symbol, base]) >= 2:
            bases[symbol] = base
    votes = {k: tuple(sorted(v)) for k, v in voters.items()}
    return Consensus(votes, merged, split, bases)


def entry_first(graph: Mapping[str, Iterable[str]], entry: str) -> tuple[str, ...]:
    """Order the reachable closure by caller before callee, with each SCC contiguous.

    Iterative Kosaraju traversal avoids a recursion limit on deep link graphs.
    Edges point to dependencies. A missing leaf is an error, an empty list is a leaf.
    """
    reverse = defaultdict(list)
    seen = set()
    finished = []
    stack = [(entry, False)]
    while stack:
        name, done = stack.pop()
        if done:
            finished.append(name)
        elif name not in seen:
            if name not in graph:
                raise ValueError(f"unresolved link dependency: {name}")
            seen.add(name)
            stack.append((name, True))
            for child in sorted(set(graph[name])):
                reverse[child].append(name)
                stack.append((child, False))

    order = []
    for name in reversed(finished):
        if name not in seen:
            continue
        pending = [name]
        group = []
        while pending:
            member = pending.pop()
            if member in seen:
                seen.remove(member)
                group.append(member)
                pending.extend(reverse[member])
        order.extend(sorted(group, key=lambda item: (item != entry, item)))
    return tuple(order)
