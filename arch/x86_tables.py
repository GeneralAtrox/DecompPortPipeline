"""Inline x86 jump tables: where they end, so that decoding can go on behind them.

MSVC puts a switch's table of addresses, and sometimes a table of byte indexes into it, inside the
function. Code may follow. What cannot be shown to be table is decoded, never passed over: a call
hidden there would otherwise go unnoticed.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from core.schema import RelocSite

_ENTRY = 4
_LONGEST_BIAS = 256  # `jmp [eax*4 + table-4]` for a switch whose first case is 1


@dataclass
class CodeMap:
    """What is known about the layout of one function while it is being decoded."""

    code: bytes
    base_va: int | None  # the address of a linked function, whose tables hold addresses
    relocs: dict[int, RelocSite]
    tables: set[int] = field(default_factory=set)
    reached: set[int] = field(default_factory=set)  # where jumps and table entries lead

    def add_table(self, start: int, of_addresses: bool) -> None:
        if of_addresses:
            places = range(start, min(start + _LONGEST_BIAS, len(self.code)), _ENTRY)
            start = next((at for at in places if self.entry(at) is not None), start)
        self.tables.add(start)

    def entry(self, at: int) -> int | None:
        """The offset that a table entry at `at` leads to, or None if there is no entry."""
        if at + _ENTRY > len(self.code):
            return None
        if site := self.relocs.get(at):
            target = site.addend if site.target_kind == "self" else -1
        elif self.base_va is None:
            return None
        else:
            target = int.from_bytes(self.code[at : at + _ENTRY], "little") - self.base_va
        return target if 0 <= target < len(self.code) else None

    def _entries(self, start: int) -> list[int]:
        found: list[int] = []
        at = start
        while (at == start or at not in self.tables | self.reached) and (
            target := self.entry(at)
        ) is not None:
            found.append(target)
            at += _ENTRY
        return found

    def after_table(self, start: int) -> tuple[int, int]:
        """(where the table at `start` ends, up to where the bytes behind it have no owner).

        The two are equal where code that is known to be reached, or another table, follows.
        """
        entries = self._entries(start)
        self.reached.update(entries)
        at = start + _ENTRY * len(entries)
        known = self.tables | self.reached
        if entries and at in known:
            return at, at
        limit = min((place for place in known if place > at), default=len(self.code))
        # A byte index is below the number of entries in the table that it selects from.
        count = max(len(self._entries(table)) for table in self.tables)
        rest = self.code[at:limit]
        at += len(rest) - len(rest.lstrip(bytes(range(min(count, 256)))))
        return at, limit
