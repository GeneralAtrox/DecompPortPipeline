"""Whether what stands in a bw1-decomp checkout's `build/` was made from what stands beside it.

The rule is that of ninja, and so is the remedy: an output older than an input is made again. A split that changed
nothing leaves its files as old as they were, and ninja notes in its log when it ran. What ninja does not see are the
headers that a compile read, see `bw1_includes`: an object older than one of them is as stale, but has to be deleted
before ninja makes it again.
"""
from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from projects.bw1_includes import Includes
from projects.ninja_graph import Edge, edge_key

_UNIT = re.compile(r"(?:^|/)build/[^/]+/(?:[^/]+/)?(?:src|obj)/(.+?)(?:\.fold)?\.o$", re.IGNORECASE)
_COMPILED = re.compile(r"(?:^|/)build/[^/]+/(?:[^/]+/)?src/.+\.o$", re.IGNORECASE)
_FORCED = re.compile(r"/FI(\S+)")
_SHOWN = 4
_LOG_EPOCH_S = 978_296_800  # what the times of `.ninja_log` count from on Windows, in steps of 100 ns


def unit_of(path: str) -> str:
    """`Black/Camera` for its object, compiled, folded or split; empty for any other file."""
    found = _UNIT.search(path.replace("\\", "/"))
    return found[1] if found else ""


@dataclass(frozen=True)
class StaleBuild:
    build: str
    reasons: tuple[str, ...]

    def __str__(self) -> str:
        more = f" and {len(self.reasons) - _SHOWN} more" if len(self.reasons) > _SHOWN else ""
        remedy = f"run configure.py --version {self.build} and ninja"
        return f"stale: {'; '.join(self.reasons[:_SHOWN])}{more}: {remedy}"


def _time(path: Path) -> int | None:
    return path.stat().st_mtime_ns if path.is_file() else None


def _logged(root: Path, output: str) -> int:
    """When ninja last ran the command that makes this file, or 0."""
    log = root / ".ninja_log"
    if not log.is_file():
        return 0
    rows = (line.split("\t") for line in log.read_text(encoding="utf-8", errors="replace").splitlines())
    times = [int(row[2]) for row in rows if len(row) == 5 and edge_key(row[3]) == edge_key(output) and row[2].isdigit()]
    return (times[-1] + _LOG_EPOCH_S * 10**7) * 100 if times else 0


def stale_config(root: Path, build: str) -> StaleBuild | None:
    """The split of the original, by its config.json. dtk reads the files of `config/<build>`."""
    made = _time(root / "build" / build / "config.json")
    if made is None:
        return StaleBuild(build, (f"no build/{build}/config.json",))
    made = max(made, _logged(root, f"build/{build}/config.json"))
    files = [path for path in sorted((root / "config" / build).rglob("*")) if path.is_file()]
    newer = [path.relative_to(root).as_posix() for path in files if path.stat().st_mtime_ns > made]
    return StaleBuild(build, tuple(f"{name} is newer than the split" for name in newer)) if newer else None


def linked_objects(graph: Mapping[str, Edge], inputs: Sequence[str]) -> Iterator[str]:
    """What is linked, with each library that the project archives itself as the objects in it."""
    for name in inputs:
        edge = graph.get(edge_key(name))
        if edge is not None and edge.rule == "archive":
            yield from linked_objects(graph, edge.inputs)
        else:
            yield name


def _compiles(graph: Mapping[str, Edge], inputs: Sequence[str]) -> dict[str, Edge]:
    """{compiled object: how it is made} of what is linked, folded and archived objects included."""
    found = {}
    for name in linked_objects(graph, inputs):
        edge = graph.get(edge_key(name))
        while edge is not None and edge.rule == "fold":
            name = edge.inputs[0]
            edge = graph.get(edge_key(name))
        if edge is not None and edge.inputs and _COMPILED.search(name.replace("\\", "/")):
            found[name.replace("\\", "/")] = edge
    return found


def _precompiled(graph: Mapping[str, Edge], compiles: Mapping[str, Edge]) -> dict[str, Edge]:
    """{precompiled header: how it is made} of those that the objects are compiled with."""
    names = {other.replace("\\", "/") for edge in compiles.values() for other in edge.others if other.lower().endswith(".pch")}
    return {name: edge for name in sorted(names) if (edge := graph.get(edge_key(name))) is not None and edge.inputs}


def newer_headers(
    root: Path, graph: Mapping[str, Edge], inputs: Sequence[str], includes: Includes | None = None
) -> tuple[str, ...]:
    """The headers that were written, or deleted, after an object or a precompiled header that reads them was made, each
    with the number of those. One that is gone and that no other file stands in for is newer than all of them."""
    includes, behind = includes or Includes(root), {}
    compiles = _compiles(graph, inputs)
    for name, edge in (compiles | _precompiled(graph, compiles)).items():
        if (made := _time(root / name)) is None:
            continue
        forced = _FORCED.findall(edge.variables.get("cflags", ""))
        lost = includes.lost(edge.inputs[0], forced)
        for header in includes.below(edge.inputs[0], forced):
            if header in lost or includes.changed_at(header) > made:
                behind.setdefault(header, []).append(name)
    return tuple(
        f"{includes.name(header)} is {'gone' if includes.written(header) is None else 'newer than what was compiled with it'}"
        f" ({min(names)}{f' and {len(names) - 1} more' if names[1:] else ''}; delete it, as ninja does not follow headers)"
        for header, names in sorted(behind.items())
    )  # fmt: skip


def stale_objects(
    root: Path, build: str, graph: Mapping[str, Edge], inputs: Sequence[str], includes: Includes | None = None
) -> StaleBuild | None:
    """The compiled objects and precompiled headers that are missing, or older than what they are made from."""
    reasons, compiles = [], _compiles(graph, inputs)
    for name, edge in (_precompiled(graph, compiles) | compiles).items():
        source = edge.inputs[0].replace("\\", "/")
        made, written = _time(root / name), _time(root / source)
        if made is None:
            reasons.append(f"{name} was not built")
            continue
        if written is None:
            reasons.append(f"{source} is gone, and its object is still linked")
        elif written > made:
            reasons.append(f"{source} is newer than its object")
        for header in _precompiled(graph, {name: edge}):
            if (at := _time(root / header)) is not None and at > made:
                reasons.append(f"{header} is newer than {name}")
    for name in linked_objects(graph, inputs):
        edge = graph.get(edge_key(name))
        # The objects that the split or a library gives to a fold are as old as the split, which `stale_config` judges.
        if edge is not None and edge.rule == "fold" and _COMPILED.search(edge.inputs[0].replace("\\", "/")):
            folded, compiled = _time(root / name), _time(root / edge.inputs[0])
            if folded is None or compiled is not None and compiled > folded:
                reasons.append(f"{name.replace(chr(92), '/')} was not folded from its object")
    reasons += newer_headers(root, graph, inputs, includes)
    return StaleBuild(build, tuple(reasons)) if reasons else None
