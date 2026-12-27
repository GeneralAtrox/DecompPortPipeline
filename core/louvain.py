"""Louvain communities of a call graph, and a leaf-first order to match its functions in.

Pure Python and deterministic: nodes are visited in sorted order and a tie goes to the smaller id.
A graph is `{function: callees}`; a callee listed twice, or `{callee: weight}`, weighs more. Callees
that are no key of the graph are resolved already (library or matched) and are left out.
"""
from __future__ import annotations

import heapq
from collections import defaultdict
from collections.abc import Collection, Mapping

Graph = Mapping[str, Collection[str] | Mapping[str, float]]
_Adjacency = dict[str, dict[str, float]]
_MAX_SWEEPS = 100
_EPSILON = 1e-12


def _weighted(graph: Graph) -> tuple[_Adjacency, dict[str, float]]:
    """The graph without directions: the weights between two nodes, and each node's self-loops."""
    adjacency: _Adjacency = {node: defaultdict(float) for node in sorted(graph)}
    loops = dict.fromkeys(adjacency, 0.0)
    for node in adjacency:
        callees = graph[node]
        if isinstance(callees, Mapping):
            edges = sorted(callees.items())
        else:
            edges = [(callee, 1.0) for callee in sorted(callees)]
        for callee, weight in edges:
            if not weight > 0:
                raise ValueError(f"call weight {node} -> {callee} must be above 0")
            if callee == node:
                loops[node] += weight
            elif callee in adjacency:
                adjacency[node][callee] += weight
                adjacency[callee][node] += weight
    return adjacency, loops


def _move_nodes(adjacency: _Adjacency, loops: Mapping[str, float]) -> dict[str, str]:
    """Move single nodes to the neighbouring community that gains the most modularity."""
    community = {node: node for node in adjacency}
    degree = {node: sum(adjacency[node].values()) + 2 * loops[node] for node in adjacency}
    double_m = sum(degree.values())
    total = dict(degree)
    for _ in range(_MAX_SWEEPS if double_m else 0):
        moved = False
        for node in sorted(adjacency):
            own = community[node]
            total[own] -= degree[node]
            links: dict[str, float] = defaultdict(float)
            for other, weight in sorted(adjacency[node].items()):
                links[community[other]] += weight
            best, best_gain = own, links.get(own, 0.0) - total[own] * degree[node] / double_m
            for label in sorted(links):
                gain = links[label] - total[label] * degree[node] / double_m
                if gain > best_gain + _EPSILON:
                    best, best_gain = label, gain
            total[best] += degree[node]
            if best != own:
                community[node], moved = best, True
        if not moved:
            break
    return community


def louvain_communities(graph: Graph) -> list[list[str]]:
    """Sorted communities, the one with the smallest id first."""
    adjacency, loops = _weighted(graph)
    members = {node: [node] for node in adjacency}
    while True:
        community = _move_nodes(adjacency, loops)
        groups: dict[str, list[str]] = defaultdict(list)
        for node in sorted(adjacency):
            groups[community[node]].append(node)
        if len(groups) == len(adjacency):
            return sorted(sorted(group) for group in members.values())
        # Each group becomes one node, named after its smallest member.
        name = {label: min(group) for label, group in groups.items()}
        joined: _Adjacency = {name[label]: defaultdict(float) for label in groups}
        joined_loops = dict.fromkeys(joined, 0.0)
        merged: dict[str, list[str]] = {key: [] for key in joined}
        for node in sorted(adjacency):
            mine = name[community[node]]
            merged[mine] += members[node]
            joined_loops[mine] += loops[node]
            for other, weight in sorted(adjacency[node].items()):
                theirs = name[community[other]]
                if theirs != mine:
                    joined[mine][theirs] += weight
                elif node < other:
                    joined_loops[mine] += weight
        adjacency, loops, members = joined, joined_loops, merged


def _fewest_first(needs: Mapping[str, set[str]], tiebreak: Mapping[str, tuple[int, int]]) -> list[str]:
    """Take the item that needs the fewest untaken ones, again and again. A cycle does not stop
    it: its member with the fewest open needs goes first."""
    open_count = {item: len(wanted) for item, wanted in needs.items()}
    users: dict[str, list[str]] = defaultdict(list)
    for item, wanted in needs.items():
        for other in wanted:
            users[other].append(item)
    heap = [(count, tiebreak[item], item) for item, count in open_count.items()]
    heapq.heapify(heap)
    order: list[str] = []
    taken: set[str] = set()
    while heap:
        count, extra, item = heapq.heappop(heap)
        if item in taken or count != open_count[item]:
            continue
        taken.add(item)
        order.append(item)
        for user in users[item]:
            if user not in taken:
                open_count[user] -= 1
                heapq.heappush(heap, (open_count[user], tiebreak[user], user))
    return order


def bottom_up_communities(graph: Graph, ranks: Mapping[str, int] | None = None) -> list[list[str]]:
    """The communities, those that wait for the fewest others first, and inside each the leaves
    first, so that a function's matched callees are there before the function."""
    calls = {node: {c for c in graph[node] if c in graph and c != node} for node in graph}
    groups = {group[0]: group for group in louvain_communities(graph)}
    home = {node: label for label, group in groups.items() for node in group}
    needs = {
        label: {home[callee] for node in group for callee in calls[node]} - {label}
        for label, group in groups.items()
    }
    done: set[str] = set()
    ordered = []
    # Prepare may break ties, but never changes the communities or the dependency counts.
    priority = ranks or {}
    last = max(priority.values(), default=-1) + 1
    group_rank = {label: (0, min(priority.get(n, last) for n in group)) for label, group in groups.items()}
    for label in _fewest_first(needs, group_rank):
        inside = set(groups[label])
        outside = {node: (len(calls[node] - inside - done), priority.get(node, last)) for node in inside}
        ordered.append(_fewest_first({node: calls[node] & inside for node in inside}, outside))
        done |= inside
    return ordered


def bottom_up_order(graph: Graph, ranks: Mapping[str, int] | None = None) -> list[str]:
    return [node for group in bottom_up_communities(graph, ranks) for node in group]
