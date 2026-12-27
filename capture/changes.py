"""What changed in a program's memory since the last look, found while the memory is read.

The last look is kept in full. Each part is read and compared by several threads, outside Python's lock.
"""
from __future__ import annotations

import ctypes
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable, Iterable

PAGE = 4096
_BLOCK = 16 * PAGE
_PART = 1 << 20

_compare = ctypes.CDLL("ucrtbase").memcmp
_compare.restype, _compare.argtypes = ctypes.c_int, (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)

ReadInto = Callable[[int, memoryview], None]


@dataclass(frozen=True)
class Changes:
    regions: list[tuple[int, int]]
    runs: list[tuple[int, bytes]]


def _address(data: bytearray) -> int:
    return ctypes.addressof(ctypes.c_char.from_buffer(data))


def _changed_runs(new: int, old: int, size: int) -> list[tuple[int, int]]:
    """(start, end) of the runs of pages that differ between two addresses."""
    if not _compare(new, old, size):
        return []
    runs: list[tuple[int, int]] = []
    for block in range(0, size, _BLOCK):
        block_end = min(block + _BLOCK, size)
        if not _compare(new + block, old + block, block_end - block):
            continue
        for at in range(block, block_end, PAGE):
            end = min(at + PAGE, size)
            if _compare(new + at, old + at, end - at):
                if runs and runs[-1][1] == at:
                    runs[-1] = (runs[-1][0], end)
                else:
                    runs.append((at, end))
    return runs


class ChangeFinder:
    def __init__(self) -> None:
        self._last: dict[int, bytearray] = {}
        self._readers = ThreadPoolExecutor(min(8, os.cpu_count() or 1))
        self._own = threading.local()

    def close(self) -> None:
        self._readers.shutdown()

    def look(self, regions: Iterable[tuple[int, int]], read_into: ReadInto) -> Changes:
        """`regions` are (base, size). Do not look again after a failed read."""
        regions = list(regions)
        kept, parts = {}, []
        for base, size in regions:
            old = self._last.get(base)
            known = old is not None and len(old) == size
            kept[base] = old if known else bytearray(size)
            parts += [(base, at, min(_PART, size - at), known) for at in range(0, size, _PART)]
        self._last = kept
        found = self._readers.map(lambda part: self._part(read_into, *part), parts)
        return Changes(regions, [run for runs in found for run in runs])

    def _part(self, read_into: ReadInto, base: int, at: int, size: int, known: bool) -> list[tuple[int, bytes]]:
        last = memoryview(self._last[base])[at : at + size]
        if not known:
            read_into(base + at, last)
            return [(base + at, bytes(last))]
        if not hasattr(self._own, "buffer"):
            self._own.buffer = bytearray(_PART)
        new = memoryview(self._own.buffer)[:size]
        read_into(base + at, new)
        found = []
        for start, end in _changed_runs(_address(self._own.buffer), _address(self._last[base]) + at, size):
            data = bytes(new[start:end])
            last[start:end] = data
            found.append((base + at + start, data))
        return found
