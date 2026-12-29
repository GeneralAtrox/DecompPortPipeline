"""AMD64 PE exception directory. RVAs are relative to the optional header ImageBase."""
from __future__ import annotations

import struct
from bisect import bisect_left
from dataclasses import dataclass, field

from formats.base import BinaryImage, FormatError


@dataclass(frozen=True, slots=True)
class RuntimeFunction:
    begin_va: int
    end_va: int
    unwind_va: int
    version: int
    flags: int
    prologue_size: int
    codes: bytes
    frame: int
    handler_va: int | None = None
    chained: RuntimeFunction | None = None

    @property
    def function_bytes(self) -> int:
        return self.end_va - self.begin_va


@dataclass(frozen=True)
class Win64Pdata:
    entries: tuple[RuntimeFunction, ...] = ()
    begins: tuple[int, ...] = field(init=False)

    def __post_init__(self):
        object.__setattr__(self, "begins", tuple(r.begin_va for r in self.entries))

    def __iter__(self):
        return iter(self.entries)

    def __len__(self):
        return len(self.entries)

    def within(self, start: int, end: int) -> tuple[RuntimeFunction, ...]:
        return self.entries[bisect_left(self.begins, start):bisect_left(self.begins, end)]

    def at(self, va: int) -> RuntimeFunction | None:
        index = bisect_left(self.begins, va)
        if index < len(self) and self.begins[index] == va:
            return self.entries[index]
        return None


@dataclass(frozen=True, eq=False)
class Win64PeImage(BinaryImage):
    base_va: int = 0
    pdata: Win64Pdata = Win64Pdata()


def parse_pdata(image: Win64PeImage, rva: int, size: int, image_size: int) -> Win64Pdata:
    def checked(at, length, code=False):
        if not at or at + length > image_size:
            raise FormatError(f"out-of-image unwind RVA {at:#x}")
        va = image.base_va + at
        section = image.section_at(va, length)
        if va + length > section.va + len(section.data) or code and not section.executable:
            raise FormatError(f"invalid unwind extent {at:#x}+{length:#x}")
        return va

    def read(at, length):
        return image.read_va(checked(at, length), length)

    def entry(begin, end, unwind, seen=()):
        if end <= begin:
            raise FormatError(f"invalid runtime function {begin:#x}..{end:#x}")
        start = checked(begin, end - begin, True)
        if unwind % 4 or unwind in seen or len(seen) >= 64:
            raise FormatError(f"invalid unwind chain at {unwind:#x}")
        info, prologue, count, frame = read(unwind, 4)
        version, flags = info & 7, info >> 3
        if version not in (1, 2) or flags > 4:
            raise FormatError(f"invalid unwind header {info:#x}")
        length = 4 + 2 * (count + count % 2)
        extra = 12 if flags == 4 else 4 if flags else 0
        raw = read(unwind, length + extra)
        handler = chain = None
        if flags == 4:
            chain = entry(*struct.unpack_from("<III", raw, length), (*seen, unwind))
        elif flags:
            handler = checked(struct.unpack_from("<I", raw, length)[0], 1, True)
        return RuntimeFunction(start, image.base_va + end, image.base_va + unwind,
                               version, flags, prologue, raw[4:4 + 2 * count], frame, handler, chain)

    if not size and not rva:
        return Win64Pdata()
    if not size or size % 12 or rva % 4:
        raise FormatError("invalid AMD64 exception directory size or alignment")
    records = []
    for row in struct.iter_unpack("<III", read(rva, size)):
        record = entry(*row)
        if records and records[-1].end_va > record.begin_va:
            raise FormatError("overlapping or unordered runtime functions")
        records.append(record)
    return Win64Pdata(tuple(records))
