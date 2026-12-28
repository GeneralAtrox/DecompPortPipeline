"""Louvain communities of a call graph, and a leaf-first order to match its functions in.

Pure Python and deterministic: nodes are visited in sorted order and a tie goes to the smaller id.
A graph is `{function: callees}`; a callee listed twice, or `{callee: weight}`, weighs more. Callees
that are no key of the graph are resolved already (library or matched) and are left out.
"""
from __future__ import annotations

import heapq
from collections import defaultdict
from collections.abc import Collection, Mapping
from itertools import groupby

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


def _components(calls: dict[str, set[str]]) -> dict[str, set[str]]:
    """Kosaraju's two passes, using explicit stacks even for long chains of callees."""
    callers: dict[str, list[str]] = defaultdict(list)
    seen = set()
    finished = []
    for root in calls:
        if root in seen:
            continue
        seen.add(root)
        stack = [(root, iter(calls[root]))]
        while stack:
            node, edges = stack[-1]
            callee = next(edges, None)
            if callee is None:
                finished.append(node)
                stack.pop()
                continue
            callers[callee].append(node)
            if callee not in seen:
                seen.add(callee)
                stack.append((callee, iter(calls[callee])))

    components = {}
    for root in reversed(finished):
        if root not in seen:
            continue
        seen.remove(root)
        members = {root}
        pending = [root]
        while pending:
            for caller in callers[pending.pop()]:
                if caller in seen:
                    seen.remove(caller)
                    members.add(caller)
                    pending.append(caller)
        components[min(members)] = members
    return components


def _dependencies(calls: dict[str, set[str]], groups: Mapping[str, Collection[str]]) -> dict[str, set[str]]:
    home = {node: label for label, group in groups.items() for node in group}
    return {
        label: {home[callee] for node in group for callee in calls[node]} - {label}
        for label, group in groups.items()
    }


def bottom_up_communities(graph: Graph, ranks: Mapping[str, int] | None = None) -> list[list[str]]:
    """Return contiguous runs of a community. Dependencies can require revisiting one."""
    calls = {node: {c for c in graph[node] if c in graph and c != node} for node in graph}
    components = _components(calls)
    needs = _dependencies(calls, components)

    # Even a DAG can have mutually dependent Louvain communities. Use their old leaf-first
    # order as a preference only, never as a substitute for the function dependencies.
    groups = {group[0]: group for group in louvain_communities(graph)}
    labels = _fewest_first(_dependencies(calls, groups), dict.fromkeys(groups, (0, 0)))
    community = {node: i for i, label in enumerate(labels) for node in groups[label]}
    priority = ranks or {}
    last = max(priority.values(), default=-1) + 1
    key = {node: (priority.get(node, last), community[node]) for node in calls}
    tie = {label: min(key[n] for n in members) for label, members in components.items()}

    # The condensed graph is acyclic, so the fewest open dependencies is always zero.
    ordered = []
    for label in _fewest_first(needs, tie):
        members = components[label]
        if len(members) == 1:
            ordered.append(label)
        else:
            inside = {node: calls[node] & members for node in members}
            ordered.extend(_fewest_first(inside, key))
    return [list(run) for _, run in groupby(ordered, community.__getitem__)]


def bottom_up_order(graph: Graph, ranks: Mapping[str, int] | None = None) -> list[str]:
    return [node for group in bottom_up_communities(graph, ranks) for node in group]
