"""What a recording shows: changed variables, variables that behave like counters, and live objects."""
from __future__ import annotations

import struct
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from capture.store import MemoryImage, Recording
from core.codec import require
from formats.base import BinaryImage
from formats.pe_coff import parse_pe
from symbols.readers.rtti import extract_rtti

_WORD = struct.Struct("<I")


@dataclass(frozen=True)
class Program:
    """The program that was recorded, at the address where it was loaded."""

    image: BinaryImage
    base: int
    size: int
    shift: int  # from the file's addresses to the running ones

    @classmethod
    def of(cls, recording: Recording, path: Path | None = None) -> Program:
        """From the recorded path, or a copy of the same file elsewhere."""
        import hashlib

        facts = recording.facts
        data = Path(path or facts["exe"]).read_bytes()
        require(hashlib.sha256(data).hexdigest() == facts["exe_sha256"],
                f"{path or facts['exe']} is not the program that was recorded")  # fmt: skip
        header = _WORD.unpack_from(data, 0x3C)[0]
        preferred = _WORD.unpack_from(data, header + 0x34)[0]
        return cls(parse_pe(data), facts["base"], facts["size"], facts["base"] - preferred)

    def owns(self, va: int) -> bool:
        return self.base <= va < self.base + self.size

    def vtables(self) -> dict[int, str]:
        """Running address of each class's primary vtable. Secondary ones would count an object twice."""
        return {t.va + self.shift: t.class_name for t in extract_rtti(self.image).vtables if not t.offset}


def words(data: bytes | bytearray) -> memoryview:
    return memoryview(data)[: len(data) & ~3].cast("I")


def changed_words(old: MemoryImage, new: MemoryImage) -> Iterator[tuple[int, int, int]]:
    """(address, before, after) in memory that both snapshots have."""
    for base, data in new.regions.items():
        before = old.regions.get(base)
        if before is None:
            continue
        size = min(len(before), len(data))
        for page in range(0, size, 4096):
            a, b = before[page : page + 4096], data[page : page + 4096]
            if a != b:
                for place, (was, now) in enumerate(zip(words(a), words(b))):
                    if was != now:
                        yield base + page + place * 4, was, now


@dataclass(frozen=True)
class CounterWord:
    va: int
    first: int
    last: int
    steps: int  # how many snapshots saw it go up


def rising_words(recording: Recording, program: Program, start: int, end: int) -> list[CounterWord]:
    """Words of the program's own data that never fall and rise between most snapshots: ticks, frame
    numbers and clocks. Neighbours in time are compared, so a value that wrapped is left out."""
    first: dict[int, int] = {}
    last: dict[int, int] = {}
    ups: Counter[int] = Counter()
    fallen: set[int] = set()
    held: dict[int, bytes] = {}
    for _, image in recording.images(range(start, end + 1)):
        now = {base: bytes(data) for base, data in image.regions.items() if program.owns(base)}
        if held:
            old = MemoryImage({k: bytearray(v) for k, v in held.items()})
            for va, was, value in changed_words(old, MemoryImage({k: bytearray(v) for k, v in now.items()})):
                first.setdefault(va, was)
                last[va] = value
                if value > was:
                    ups[va] += 1
                else:
                    fallen.add(va)
        held = now
    need = max(1, (end - start) * 3 // 4)
    found = [CounterWord(va, first[va], last[va], n) for va, n in ups.items() if va not in fallen and n >= need]
    return sorted(found, key=lambda c: (c.last - c.first, c.va))


def live_objects(image: MemoryImage, vtables: dict[int, str], program: Program) -> dict[str, list[int]]:
    """Addresses of objects by class: words outside the program's code that hold a class's vtable.
    Freed objects whose memory was not reused are counted too, and so are copies on the stack."""
    found: dict[str, list[int]] = defaultdict(list)
    for base, data in image.regions.items():
        view = words(data)
        for page in range(0, len(view), 1024):
            hits = vtables.keys() & set(view[page : page + 1024])
            if hits:
                for place in range(page, min(page + 1024, len(view))):
                    if view[place] in hits:
                        found[vtables[view[place]]].append(base + place * 4)
    return found
