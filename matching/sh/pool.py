"""Which bytes of SuperH code are instructions, and which are constants, switch tables or padding.

Constants stand between and behind the functions, and two functions of one file may share them. So
the code is followed from every entry: what a load reads is a constant, what a jump by a table
reads is that table, and nothing else is taken for either.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Literal, Mapping, Sequence

from arch.sh_code import CodeText, Reach, follow
from arch.sh_insns import NOP, pool_load, shifted_reference
from formats.sh_unit import ShObjectUnit, owns_literal
from matching.sh.frames import LONGEST_PADDING, is_unused_end
from matching.sh.link import LinkedObject, LinkedSection

Kind = Literal[
    "CODE", "POOL16", "POOL32", "JUMPTABLE8", "JUMPTABLE16", "JUMPTABLE32", "PAD", "UNKNOWN",
    "RODATA_IN_TEXT",
]


@dataclass(frozen=True)
class CodeMap:
    """`kinds` has one entry for each halfword from `base` on. `issues` are contradictions, such as
    an instruction inside a constant."""

    base: int
    endian: str
    words: tuple[int, ...]
    kinds: tuple[Kind, ...]
    reaches: Mapping[int, Reach]
    issues: tuple[tuple[int, str], ...] = ()
    data_users: Mapping[int, set[int]] = field(default_factory=dict)

    @property
    def end(self) -> int:
        return self.base + 2 * len(self.kinds)

    def kind_at(self, address: int) -> Kind:
        return self.kinds[(address - self.base) // 2]

    def word_at(self, address: int) -> int:
        return self.words[(address - self.base) // 2]

    def counts(self) -> dict[str, int]:
        return dict(Counter(self.kinds))

    def owners(self, address: int) -> tuple[int, ...]:
        """The entries of the functions that use the byte at `address`."""
        users = self.data_users.get(address & ~1, ())
        return tuple(entry for entry, reach in self.reaches.items() if entry in users or reach.holds(address))

    def unreached(self) -> list[tuple[int, int]]:
        """The (first, end) ranges that are neither used nor padding."""
        found: list[tuple[int, int]] = []
        for index, kind in enumerate(self.kinds):
            if kind != "UNKNOWN":
                continue
            at = self.base + 2 * index
            if found and found[-1][1] == at:
                found[-1] = (found[-1][0], at + 2)
            else:
                found.append((at, at + 2))
        return found

    def read(self, address: int, width: int) -> int | None:
        """Two or four bytes at an even address, or None outside of the code."""
        first = (address - self.base) // 2
        if address % 2 or not 0 <= first <= len(self.words) - width // 2:
            return None
        words = self.words[first : first + width // 2]
        return int("".join(f"{word:04x}" for word in words[:: 1 if self.endian == ">" else -1]), 16)

    def is_dead_end(self, entry: int, first: int, stop: int) -> bool:
        """Whether the unused halfwords from `first` to `stop` are the end of the function at `entry`
        and padding behind it. SHC may put constants in front of that end, too."""
        words = self.words[(first - self.base) // 2 : (stop - self.base) // 2]
        if first - 2 in self.data_users:
            return False
        slot = first - 2
        while slot > entry and self.kind_at(slot) not in ("CODE", "UNKNOWN"):
            slot -= 2
        return is_unused_end(self.reaches[entry], slot - 2, first, words, self.read)


def effective_address(word: int, pc: int) -> int:
    """What a PC-relative load at `pc` reads. Only the longword forms round down to four."""
    load = pool_load(word, pc)
    if load is None:
        raise ValueError(f"{word:#06x} is no PC-relative load")
    return load.address


def text_constants(unit, text: LinkedSection) -> dict[int, tuple[int, int]]:
    """Map each relocated pool cell to the linked extent of its in-text constant."""
    if not isinstance(unit, ShObjectUnit):
        return {}
    spans = unit.text_data.get(text.section.index, ())
    starts = [first for first, _ in spans]
    found = {}
    for f in text.fields:
        if f.site.kind != "R_SH_IMM32" or f.value is None:
            continue
        offset = f.value - text.va
        index = bisect_right(starts, offset) - 1
        if index >= 0:
            first, stop = spans[index]
            if first <= offset < stop:
                found[f.address] = text.va + first, text.va + stop
    return found


def build_sh_code_map(
    code: bytes,
    base: int,
    endian: str,
    entries: Iterable[int],
    *,
    data: Iterable[tuple[int, int]] = (),
    padding: Iterable[tuple[int, int]] = (),
    text_data: Mapping[int, tuple[int, int]] | None = None,
) -> CodeMap:
    """`entries` are the addresses of the known functions; what they call by `bsr` is followed too.

    `data` are ranges that the object says are constants, and `padding` ranges that it leaves to
    the linker. They fill in what no function uses, but do not win over what the code shows.
    """
    text = CodeText(code, base, endian)
    words, end = text.words, text.end
    reaches: dict[int, Reach] = {}
    waiting = sorted(set(entries), reverse=True)
    while waiting:
        entry = waiting.pop()
        if entry in reaches:
            continue
        if not base <= entry < end or entry % 2:
            raise ValueError(f"entry {entry:#x} is not in the code from {base:#x} to {end:#x}")
        reaches[entry] = reach = follow(text, entry)
        inside = {address for address in reach.calls if base <= address < end}
        waiting += sorted(inside - set(reaches), reverse=True)
    kinds: dict[int, Kind] = {}
    issues: dict[int, str] = {}

    def mark(first: int, stop: int, kind: Kind) -> None:
        for address in range(first & ~1, stop, 2):
            if not base <= address < end:
                issues[address] = f"{kind} is outside the code"
            elif kinds.setdefault(address, kind) != kind:
                issues[address] = f"{kinds[address]} and {kind} at the same place"

    for reach in reaches.values():
        for address in reach.code:
            mark(address, address + 2, "CODE")
        for table in reach.tables:
            mark(table.address, table.end, _table_kind(table.width))
        for ref in reach.refs:
            if ref.width:
                mark(ref.address, ref.address + ref.width, "POOL32" if ref.width == 4 else "POOL16")
    users: dict[int, set[int]] = {}
    if text_data:
        for entry, reach in reaches.items():
            for ref in reach.refs:
                if ref.width == 4 and ref.address in text_data:
                    first, stop = text_data[ref.address]
                    mark(first, stop, "RODATA_IN_TEXT")
                    for address in range(first, stop, 2):
                        users.setdefault(address, set()).add(entry)
    for first, stop in data:
        for address in range(first & ~1, stop, 2):
            if base <= address < end:
                kinds.setdefault(address, "POOL32" if stop - first >= 4 else "POOL16")
    for first, stop in padding:
        for address in range(first & ~1, stop, 2):
            kinds.setdefault(address, "PAD")
    _find_padding(words, base, kinds)
    return CodeMap(
        base, endian, words,
        tuple(kinds.get(base + 2 * index, "UNKNOWN") for index in range(len(words))),
        dict(sorted(reaches.items())), tuple(sorted(issues.items())), users,
    )  # fmt: skip


def literal_errors(code: CodeMap, linked: LinkedObject) -> list[tuple[int, int, str]]:
    """Each load must retain its section offset and read bytes the TU actually compares.
    A separately placed initialized section may own a cell beyond the end of the code.
    """
    errors = []
    for ref in {ref for reach in code.reaches.values() for ref in reach.refs}:
        if shifted_reference(code.word_at(ref.insn), ref.insn - code.base, ref.insn):
            errors.append((ref.insn, 0, "placement changes PC-relative offset"))
        if not ref.width:
            continue
        if not any(owns_literal(linked.unit, p.section, ref.address - p.va, ref.width)
                   for p in linked.sections.values()):
            errors.append((ref.insn, ref.width, f"no complete {ref.width}-byte literal at {ref.address:#x}"))
    return errors


def _table_kind(width: int) -> Kind:
    return "JUMPTABLE8" if width == 1 else "JUMPTABLE16" if width == 2 else "JUMPTABLE32"


def _find_padding(words: Sequence[int], base: int, kinds: dict[int, Kind]) -> None:
    """Short runs of `nop` or zero that nothing uses."""
    index = 0
    while index < len(words):
        stop = index
        while stop < len(words) and base + 2 * stop not in kinds:
            stop += 1
        run = words[index:stop]
        after_data = kinds.get(base + 2 * index - 2) == "RODATA_IN_TEXT"
        if run and not after_data and 2 * len(run) < LONGEST_PADDING and set(run) <= {0, NOP}:
            kinds.update({base + 2 * at: "PAD" for at in range(index, stop)})
        index = stop + 1
