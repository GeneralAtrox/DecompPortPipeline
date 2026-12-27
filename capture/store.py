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

from capture.changes import Changes
from core.codec import require

_VERSION = 1


class Recorder:
    def __init__(self, folder: Path, facts: dict) -> None:
        folder.mkdir(parents=True, exist_ok=False)
        (folder / "run.json").write_text(json.dumps({"version": _VERSION, **facts}, indent=1), "utf-8")
        self._pages = open(folder / "pages.bin", "wb")
        self._lines = open(folder / "snapshots.jsonl", "w", encoding="utf-8", newline="\n")
        self._packers = ThreadPoolExecutor(min(8, os.cpu_count() or 1))
        self.count = self.stored = 0

    def __enter__(self) -> Recorder:
        return self

    def __exit__(self, *_) -> None:
        self._packers.shutdown()
        self._pages.close()
        self._lines.close()

    def add(self, at: float, pause_ms: float, changes: Changes) -> None:
        packed = self._packers.map(lambda run: zlib.compress(run[1], 1), changes.runs)
        runs = []
        for (va, data), part in zip(changes.runs, packed):
            runs.append((va, len(data), self.stored, len(part)))
            self._pages.write(part)
            self.stored += len(part)
        self._pages.flush()
        row = {"t": round(at, 6), "pause_ms": round(pause_ms, 3), "regions": changes.regions, "runs": runs}
        self._lines.write(json.dumps(row, separators=(",", ":")) + "\n")
        self._lines.flush()
        self.count += 1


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
