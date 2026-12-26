"""Whether what stands in a bw1-decomp checkout's `build/` was made from what stands beside it.

The rule is that of ninja, and so is the remedy: an output older than an input is made again. A split that changed
nothing leaves its files as old as they were, and ninja notes in its log when it ran. What ninja cannot see, the
headers that a compile read, is told apart: such an object may be right.
"""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from projects.ninja_graph import Edge, edge_key

_UNIT = re.compile(r"(?:^|/)build/[^/]+/(?:[^/]+/)?(?:src|obj)/(.+?)(?:\.fold)?\.o$", re.IGNORECASE)
_COMPILED = re.compile(r"(?:^|/)build/[^/]+/(?:[^/]+/)?src/.+\.o$", re.IGNORECASE)
_HEADERS = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl"})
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


def _compiles(graph: Mapping[str, Edge], inputs: Sequence[str]) -> dict[str, str]:
    """{compiled object: its source} of what is linked, folded objects included."""
    found = {}
    for name in inputs:
        edge = graph.get(edge_key(name))
        if edge is not None and edge.rule == "fold":
            name = edge.inputs[0]
            edge = graph.get(edge_key(name))
        if edge is not None and edge.inputs and _COMPILED.search(name.replace("\\", "/")):
            found[name.replace("\\", "/")] = edge.inputs[0].replace("\\", "/")
    return found


def stale_objects(root: Path, build: str, graph: Mapping[str, Edge], inputs: Sequence[str]) -> StaleBuild | None:
    """The compiled objects that are missing, or older than their source."""
    reasons = []
    for name, source in _compiles(graph, inputs).items():
        made, written = _time(root / name), _time(root / source)
        if made is None:
            reasons.append(f"{name} was not built")
        elif written is not None and written > made:
            reasons.append(f"{source} is newer than its object")
    for name in inputs:
        edge = graph.get(edge_key(name))
        # The objects that the split or a library gives to a fold are as old as the split, which `stale_config` judges.
        if edge is not None and edge.rule == "fold" and _COMPILED.search(edge.inputs[0].replace("\\", "/")):
            folded, compiled = _time(root / name), _time(root / edge.inputs[0])
            if folded is None or compiled is not None and compiled > folded:
                reasons.append(f"{name.replace(chr(92), '/')} was not folded from its object")
    return StaleBuild(build, tuple(reasons)) if reasons else None


def newer_headers(root: Path, graph: Mapping[str, Edge], inputs: Sequence[str]) -> str:
    """What to say of headers that changed after an object was compiled. The graph does not say which
    objects read them, so this is no verdict; empty if there are none."""
    made = {name: at for name in _compiles(graph, inputs) if (at := _time(root / name)) is not None}
    if not made:
        return ""
    oldest = min(made.values())
    paths = [path for path in sorted((root / "src").rglob("*")) if PurePosixPath(path).suffix.lower() in _HEADERS]
    newer = {path.relative_to(root).as_posix(): at for path in paths if (at := path.stat().st_mtime_ns) > oldest}
    if not newer:
        return ""
    behind = sum(at < max(newer.values()) for at in made.values())
    names = ", ".join(list(newer)[:_SHOWN])
    return (
        f"{len(newer)} headers ({names}) are newer than some of the {behind} objects compiled before them, "
        "and ninja does not know who reads them: only a clean build tells"
    )
