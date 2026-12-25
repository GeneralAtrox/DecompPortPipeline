"""The unwind table (.pdata) of Xbox 360 programs, and the register save routines it leads to.

Each record is two big-endian words: where a function starts, and its lengths and flags. Leaf
functions have none. A record's upper flag says that the two words before the function are its
exception handler and the handler's data.
"""
from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass
from functools import cached_property
from typing import Callable, Iterator, Sequence

from formats.base import FormatError

Reader = Callable[[int, int], bytes]  # (address, size)

RECORD_SIZE = 8
_WORD_BYTES = 4
_32_BIT, _EXCEPTION = 1 << 30, 1 << 31
_BLR = 0x4E800020


@dataclass(frozen=True, slots=True)
class PdataEntry:
    begin_va: int
    prolog_bytes: int
    function_bytes: int
    thirty_two_bit: bool
    exception_flag: bool

    @property
    def end_va(self) -> int:
        return self.begin_va + self.function_bytes

    @property
    def shape(self) -> tuple[int, int, bool, bool]:
        """Everything but the place."""
        return self.prolog_bytes, self.function_bytes, self.thirty_two_bit, self.exception_flag


def decode_info(begin_va: int, info: int) -> PdataEntry:
    return PdataEntry(
        begin_va,
        (info & 0xFF) * _WORD_BYTES,
        (info >> 8 & 0x3FFFFF) * _WORD_BYTES,
        bool(info & _32_BIT),
        bool(info & _EXCEPTION),
    )


def encode_info(entry: PdataEntry) -> int:
    lengths = entry.prolog_bytes // _WORD_BYTES | entry.function_bytes // _WORD_BYTES << 8
    return lengths | entry.thirty_two_bit * _32_BIT | entry.exception_flag * _EXCEPTION


@dataclass(frozen=True, eq=False)
class PdataTable:
    """Records in the order of their addresses. Entries are decoded when asked for: a program can
    have 70,000, and a check needs one."""

    begins: Sequence[int] = ()
    infos: Sequence[int] = ()

    def __len__(self) -> int:
        return len(self.begins)

    def __iter__(self) -> Iterator[PdataEntry]:
        return map(decode_info, self.begins, self.infos)

    def at(self, va: int) -> PdataEntry | None:
        """The record of the function that starts at `va`."""
        index = bisect.bisect_left(self.begins, va)
        if index == len(self.begins) or self.begins[index] != va:
            return None
        return decode_info(va, self.infos[index])

    def covering(self, va: int) -> PdataEntry | None:
        """The record of the function that `va` is in."""
        index = bisect.bisect_right(self.begins, va) - 1
        entry = decode_info(self.begins[index], self.infos[index]) if index >= 0 else None
        return entry if entry and va < entry.end_va else None

    def within(self, start: int, end: int) -> list[PdataEntry]:
        """The records of the functions that start in a range."""
        low, high = bisect.bisect_left(self.begins, start), bisect.bisect_left(self.begins, end)
        return list(map(decode_info, self.begins[low:high], self.infos[low:high]))

    @cached_property
    def exception_count(self) -> int:
        return sum(1 for info in self.infos if info & _EXCEPTION)

    @cached_property
    def sleds(self) -> tuple[PdataEntry, ...]:
        """The functions not marked as 32-bit code: only the register save routines are not."""
        plain = [i for i, info in enumerate(self.infos) if not info & _32_BIT]
        return tuple(decode_info(self.begins[i], self.infos[i]) for i in plain)


def parse_pdata(data: bytes) -> PdataTable:
    """A whole .pdata section. Zeros may follow the records, and nothing may follow the zeros."""
    whole = len(data) // RECORD_SIZE * RECORD_SIZE
    words = struct.unpack(f">{whole // 4}I", data[:whole])
    begins, infos = words[::2], words[1::2]
    if 0 in begins:
        count = begins.index(0)
        if any(words[2 * count :]):
            raise FormatError(f".pdata has records after an empty one, number {count}")
        begins, infos = begins[:count], infos[:count]
    if any(map(int.__ge__, begins, begins[1:])):
        raise FormatError(".pdata is not in the order of its addresses")
    if any(begin & 3 for begin in begins):
        raise FormatError(".pdata names a function that is not at a word")
    for index, (begin, info) in enumerate(zip(begins, infos)):
        length, prolog = info >> 8 & 0x3FFFFF, info & 0xFF
        if prolog > length:
            raise FormatError(f".pdata: the function at {begin:#x} is shorter than its prolog")
        if index + 1 < len(begins) and begin + _WORD_BYTES * length > begins[index + 1]:
            raise FormatError(f".pdata: the function at {begin:#x} runs into the one at {begins[index + 1]:#x}")
    return PdataTable(begins, infos)


def exception_handler(entry: PdataEntry, read: Reader) -> tuple[int, int] | None:
    """(handler, handler data) of a function that has them."""
    if not entry.exception_flag:
        return None
    return struct.unpack(">II", read(entry.begin_va - 8, 8))


def _gpr(first: int, tail: tuple[int, ...]) -> list[tuple[int, tuple[int, ...]]]:
    """One instruction per register: `first` is the one for r14, each next one is 8 bytes on."""
    rows = [(n, (first + (n - 14) * ((1 << 21) + 8),)) for n in range(14, 32)]
    return [*rows, (-1, tail)]


def _vmx(low: int, high: int) -> list[tuple[int, tuple[int, ...]]]:
    """`li r11, offset` and an indexed load or store from r12, for v14..v31 and for v64..v127."""

    def load_offset(count: int) -> int:
        return 0x39600000 | -16 * count & 0xFFFF

    rows = [(n, (load_offset(32 - n), low | n << 21)) for n in range(14, 32)]
    rows.append((-1, (_BLR,)))
    for n in range(64, 128):
        rows.append((n, (load_offset(128 - n), high | (n & 31) << 21 | (n >> 5) << 2)))
    return [*rows, (-1, (_BLR,))]


# What each routine holds, by register: entering at one saves that register and those after it.
_ROUTINES = {
    "__savegprlr_": _gpr(0xF9C1FF68, (0x9181FFF8, _BLR)),
    "__restgprlr_": _gpr(0xE9C1FF68, (0x8181FFF8, 0x7D8803A6, _BLR)),
    "__savefpr_": _gpr(0xD9CCFF70, (_BLR,)),
    "__restfpr_": _gpr(0xC9CCFF70, (_BLR,)),
    "__savevmx_": _vmx(0x7C0B61CE, 0x100B61C3),
    "__restvmx_": _vmx(0x7C0B60CE, 0x100B60C3),
}


def _layout(rows: list[tuple[int, tuple[int, ...]]]) -> tuple[bytes, dict[int, int]]:
    """(the routine's code, the offset at which each register's entry is)."""
    code, entries = b"", {}
    for register, words in rows:
        if register >= 0:
            entries[register] = len(code)
        code += struct.pack(f">{len(words)}I", *words)
    return code, entries


MILLICODE = {prefix: _layout(rows) for prefix, rows in _ROUTINES.items()}
MILLICODE_COUNT = sum(len(entries) for _, entries in MILLICODE.values())
MILLICODE_NAMES = frozenset(
    f"{prefix}{register}" for prefix, (_, entries) in MILLICODE.items() for register in entries
)


def millicode_symbols(table: PdataTable, read: Reader) -> dict[str, int]:
    """Name and address of every entry of the register save and restore routines.

    The linker places the six routines in any order, so each is known by its whole content.
    """
    known = {code: (prefix, entries) for prefix, (code, entries) in MILLICODE.items()}
    found: dict[str, int] = {}
    for sled in table.sleds:
        routine = known.get(read(sled.begin_va, sled.function_bytes))
        if routine is None:
            continue
        prefix, entries = routine
        if f"{prefix}{min(entries)}" in found:
            raise FormatError(f"two copies of {prefix}N, the second at {sled.begin_va:#x}")
        for register, offset in entries.items():
            found[f"{prefix}{register}"] = sled.begin_va + offset
    return found
