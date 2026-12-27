"""A recording: a first snapshot in full, then for each later one only the pages that changed.

A folder with `run.json`, `snapshots.jsonl` and `pages.bin`. Only whole snapshots count: one whose
line was cut off by a crash is not there.
"""
from __future__ import annotations

import json
import os
import zlib
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator

from core.codec import require

PAGE = 4096
_BLOCK = 16 * PAGE
_MAX_RUN = 1 << 20
_VERSION = 1


def changed_runs(new: bytearray, old: bytearray | None) -> Iterator[tuple[int, int]]:
    """(offset, size) of the runs of pages that differ from `old`, or of everything without one."""
    if old is None or len(old) != len(new):
        yield from ((at, min(_MAX_RUN, len(new) - at)) for at in range(0, len(new), _MAX_RUN))
        return
    if new == old:  # not as memoryviews: those compare item by item
        return
    start = None
    for block in range(0, len(new), _BLOCK):
        same_block = new[block : block + _BLOCK] == old[block : block + _BLOCK]
        for at in range(block, min(block + _BLOCK, len(new)), PAGE):
            same = same_block or new[at : at + PAGE] == old[at : at + PAGE]
            if start is not None and (same or at - start >= _MAX_RUN):
                yield start, at - start
                start = None
            if not same and start is None:
                start = at
    if start is not None:
        yield start, len(new) - start


class Recorder:
    def __init__(self, folder: Path, facts: dict) -> None:
        folder.mkdir(parents=True, exist_ok=False)
        (folder / "run.json").write_text(json.dumps({"version": _VERSION, **facts}, indent=1), "utf-8")
        self._pages = open(folder / "pages.bin", "wb")
        self._lines = open(folder / "snapshots.jsonl", "w", encoding="utf-8", newline="\n")
        self._last: dict[int, bytearray] = {}
        self._packers = ThreadPoolExecutor(min(8, os.cpu_count() or 1))
        self.count = self.stored = 0

    def __enter__(self) -> Recorder:
        return self

    def __exit__(self, *_) -> None:
        self._packers.shutdown()
        self._pages.close()
        self._lines.close()

    def add(self, at: float, pause_ms: float, memory: Iterable[tuple[int, bytearray]]) -> int:
        """Store one snapshot; returns how many bytes of memory had changed."""
        kept: dict[int, bytearray] = {}
        regions, runs, waiting = [], [], []
        for base, data in memory:
            regions.append((base, len(data)))
            for offset, size in changed_runs(data, self._last.get(base)):
                part = memoryview(data)[offset : offset + size]
                waiting.append((base + offset, size, self._packers.submit(zlib.compress, part, 1)))
            kept[base] = data
        for va, size, packing in waiting:
            packed = packing.result()
            runs.append((va, size, self.stored, len(packed)))
            self._pages.write(packed)
            self.stored += len(packed)
        self._pages.flush()
        row = {"t": round(at, 6), "pause_ms": round(pause_ms, 3), "regions": regions, "runs": runs}
        self._lines.write(json.dumps(row, separators=(",", ":")) + "\n")
        self._lines.flush()
        self._last = kept
        self.count += 1
        return sum(size for _, size, _ in waiting)


@dataclass(frozen=True)
class Snapshot:
    index: int
    t: float
    pause_ms: float
    regions: tuple[tuple[int, int], ...]
    runs: tuple[tuple[int, int, int, int], ...]


class MemoryImage:
    """The memory of one snapshot, by address."""

    def __init__(self, regions: dict[int, bytearray]) -> None:
        self.regions = regions
        self._bases = sorted(regions)

    def read(self, va: int, size: int) -> bytes | None:
        """None if the range is not inside one region."""
        place = bisect_right(self._bases, va) - 1
        if place < 0:
            return None
        base = self._bases[place]
        data = self.regions[base]
        return bytes(data[va - base : va - base + size]) if va + size <= base + len(data) else None


class Recording:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.facts = json.loads((folder / "run.json").read_text("utf-8"))
        require(self.facts.get("version") == _VERSION, f"{folder}: unknown version of recording")
        self.snapshots = tuple(self._read_lines())

    def _read_lines(self) -> Iterator[Snapshot]:
        text = (self.folder / "snapshots.jsonl").read_text("utf-8")
        for index, line in enumerate(text[: text.rfind("\n") + 1].splitlines()):
            row = json.loads(line)
            yield Snapshot(index, row["t"], row["pause_ms"], tuple(map(tuple, row["regions"])),
                           tuple(map(tuple, row["runs"])))  # fmt: skip

    def images(self, wanted: Iterable[int]) -> Iterator[tuple[int, MemoryImage]]:
        """The wanted snapshots in order. Use each before asking for the next: they share memory."""
        left = sorted(set(wanted))
        require(all(0 <= i < len(self.snapshots) for i in left),
                f"{self.folder} has snapshots 0 to {len(self.snapshots) - 1}")  # fmt: skip
        live: dict[int, bytearray] = {}
        with open(self.folder / "pages.bin", "rb") as pages:
            for snapshot in self.snapshots[: left[-1] + 1] if left else ():
                live = {
                    base: live[base] if len(live.get(base, b"")) == size else bytearray(size)
                    for base, size in snapshot.regions
                }
                bases = sorted(live)
                for va, size, offset, packed in snapshot.runs:
                    base = bases[bisect_right(bases, va) - 1]
                    pages.seek(offset)
                    data = zlib.decompress(pages.read(packed))
                    require(len(data) == size, f"snapshot {snapshot.index}: damaged page at {va:#x}")
                    live[base][va - base : va - base + size] = data
                if snapshot.index in left:
                    yield snapshot.index, MemoryImage(live)

    def pair(self, first: int, second: int) -> tuple[MemoryImage, MemoryImage]:
        """Two snapshots to hold side by side."""
        held = {i: MemoryImage({b: bytearray(d) for b, d in image.regions.items()})
                for i, image in self.images((first, second))}  # fmt: skip
        return held[first], held[second]
