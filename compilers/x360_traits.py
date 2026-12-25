"""Habits of an Xbox 360 compiler that show in its code without any source to compare with.

The same questions are asked of a game and of a small file compiled with some flags. Where the
answers differ, those are not the game's flags; where they agree, that is only a hint.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from formats.xenon_pe import XenonImage
from matching.x360_code_map import CODE, map_code

_MFLR, _REGISTER, _NOP = 0x7C0802A6, 0x1F << 21, 0x60000000
_FUSED, _APART = frozenset({28, 29, 30, 31}), frozenset({18, 20, 21, 25})  # of opcodes 59 and 63
_SAMPLE = 1500


@dataclass
class Census:
    """Counts over some functions."""

    functions: int = 0
    with_frame: int = 0
    links: int = 0  # functions that save the link register, and those that do it through r12
    link_in_r12: int = 0
    save_calls: int = 0  # functions that call a register save routine
    aligned_frames: int = 0
    handlers: int = 0
    nops: int = 0  # inside code, as /O2 puts them before loops
    words: int = 0
    fused: int = 0  # fmadds and its kind
    apart: int = 0  # plain sums and products of floats
    tables: Counter = field(default_factory=Counter)  # by the size of an entry
    smallest_table: int = 0  # cases of the smallest table of addresses
    unresolved: int = 0

    def add(self, image: XenonImage, va: int, size: int, has_handler: bool = False) -> None:
        found = map_code(image.read_va, va, size)
        code = [(4 * i, word) for i, word in enumerate(found.words) if found.marks[i] == CODE]
        first = [word for _, word in code[:16]]
        self.functions += 1
        self.handlers += has_handler
        self.words += len(code)
        self._frame(image, va, code, first)
        for table in found.tables:
            self.tables[table.entry_size] += 1
            cases = len(table.targets)
            if table.entry_size == 4 and table.is_bounded:
                self.smallest_table = min(self.smallest_table or cases, cases)
        self.unresolved += len(found.unresolved)
        for _, word in code:
            opcode = word >> 26
            if word == _NOP:
                self.nops += 1
            elif opcode in (59, 63):
                extended = word >> 1 & 31
                self.fused += extended in _FUSED
                self.apart += extended in _APART and (opcode == 59 or extended != 18)

    def _frame(self, image: XenonImage, va: int, code: list[tuple[int, int]], first: list[int]) -> None:
        pushes = [word for word in first if word >> 16 == 0x9421]
        if pushes:
            self.with_frame += 1
            self.aligned_frames += not pushes[0] & 15
        self.links += any(word & ~_REGISTER == _MFLR for word in first)
        self.link_in_r12 += _MFLR | 12 << 21 in first
        for offset, word in code[:16]:
            if word >> 26 == 18 and word & 1:
                distance = (word & 0x03FFFFFC) - ((word & 0x02000000) << 1)
                name = image.millicode_names.get(va + offset + distance, "")
                if name.startswith("__save"):
                    self.save_calls += 1
                    break

    def traits(self) -> dict[str, float | int | None]:
        """Shares that do not depend on how much code was counted. None: nothing to go by."""
        floats = self.fused + self.apart
        return {
            "link_in_r12": _share(self.link_in_r12, self.links),
            "aligned_frames": _share(self.aligned_frames, self.with_frame),
            "save_routines": _share(self.save_calls, self.with_frame),
            "exception_handlers": _share(self.handlers, self.functions),
            "nops": _share(self.nops, self.words),
            "fused_floats": _share(self.fused, floats),
            "address_tables": self.tables[4],
            "smallest_address_table": self.smallest_table or None,
        }


def _share(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def census_of(image: XenonImage, limit: int = _SAMPLE) -> Census:
    """Counts over the functions with unwind records, evenly chosen where there are many."""
    entries = [entry for entry in image.pdata if entry.thirty_two_bit]
    step = max(1, len(entries) // limit)
    found = Census()
    for entry in entries[::step]:
        found.add(image, entry.begin_va, entry.function_bytes, entry.exception_flag)
    return found
