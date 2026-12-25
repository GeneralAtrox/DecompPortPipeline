"""Which bytes of SuperH code are instructions, and which are constants, switch tables or padding.

Constants stand between and behind the functions, and two functions of one file may share them. So
the code is followed from every entry: what a load reads is a constant, what a jump by a table
reads is that table, and nothing else is taken for either.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Literal, Mapping, NamedTuple, Sequence

from arch.sh_code import (
    NOP,
    DispatchTracker,
    Table,
    branch_of,
    halfwords,
    pool_load,
    read_table,
    reader_of,
)

Kind = Literal[
    "CODE", "POOL16", "POOL32", "JUMPTABLE8", "JUMPTABLE16", "JUMPTABLE32", "PAD", "UNKNOWN"
]
_LONGEST_PADDING = 32


class PoolRef(NamedTuple):
    """The load at `insn` reads `width` bytes at `address`; `mova` reads none and has width 0."""

    insn: int
    address: int
    width: int


@dataclass
class Reach:
    """What one function consists of, wherever it is: its instructions and all they read."""

    entry: int
    code: set[int] = field(default_factory=set)
    slots: set[int] = field(default_factory=set)  # the instructions in delay slots
    refs: list[PoolRef] = field(default_factory=list)
    tables: list[Table] = field(default_factory=list)
    calls: set[int] = field(default_factory=set)  # targets of `bsr`
    leaves: set[int] = field(default_factory=set)  # targets of other branches out of the code

    def holds(self, address: int) -> bool:
        """Whether the byte at `address` belongs to the function."""
        return (
            address & ~1 in self.code
            or any(ref.address <= address < ref.address + ref.width for ref in self.refs)
            or any(table.address <= address < table.end for table in self.tables)
        )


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
        return tuple(entry for entry, reach in self.reaches.items() if reach.holds(address))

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


def effective_address(word: int, pc: int) -> int:
    """What a PC-relative load at `pc` reads. Only the longword forms round down to four."""
    load = pool_load(word, pc)
    if load is None:
        raise ValueError(f"{word:#06x} is no PC-relative load")
    return load.address


class CodeText:
    """Some code and where it runs, taken apart once for all the functions in it."""

    def __init__(self, code: bytes, base: int, endian: str) -> None:
        self.base, self.endian = base, endian
        self.words, self.read = halfwords(code, endian), reader_of(code, base, endian)
        self.end = base + 2 * len(self.words)


def follow(text: CodeText, entry: int) -> Reach:
    """The function at `entry`, by every way that its branches and switches can go. Where two ways
    meet, only what holds on both does: code is read again if a later way knows less."""
    base, end, words, read, reach = text.base, text.end, text.words, text.read, Reach(entry)
    known: dict[int, DispatchTracker] = {}  # at each instruction that is reached by itself
    tables: dict[int, Table] = {}
    waiting = [(entry, DispatchTracker(read))]
    while waiting:
        pc, tracker = waiting.pop()
        while base <= pc < end:
            if pc in known:
                if not known[pc].meet(tracker, pc):
                    break
                tracker = known[pc].went(False)
            else:
                known[pc] = tracker.went(False)
            word = words[(pc - base) // 2]
            _note(reach, word, pc)
            branch, dispatch = branch_of(word, pc), tracker.step(pc, word)
            if branch is None:
                pc += 2
                continue
            if branch.delayed and pc + 2 < end:
                slot = words[(pc + 2 - base) // 2]
                _note(reach, slot, pc + 2)
                reach.slots.add(pc + 2)
                if branch_of(slot, pc + 2) is None:
                    tracker.step(pc + 2, slot)
            if dispatch and (table := read_table(dispatch, read, base, end)):
                tables[pc] = table
                waiting += [(target, tracker.went(True)) for target in table.targets]
            if branch.target is not None:
                if branch.kind == "bsr":
                    reach.calls.add(branch.target)
                elif base <= branch.target < end:
                    waiting.append((branch.target, tracker.went(True)))
                else:
                    reach.leaves.add(branch.target)
            if not branch.falls_through:
                break
            tracker = tracker.went(False)
            pc += 4 if branch.delayed else 2
    reach.tables += tables.values()
    return reach


def _note(reach: Reach, word: int, pc: int) -> None:
    if pc not in reach.code and (load := pool_load(word, pc)):
        reach.refs.append(PoolRef(pc, load.address, load.width))
    reach.code.add(pc)


def build_sh_code_map(
    code: bytes,
    base: int,
    endian: str,
    entries: Iterable[int],
    *,
    data: Iterable[tuple[int, int]] = (),
    padding: Iterable[tuple[int, int]] = (),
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
        dict(sorted(reaches.items())), tuple(sorted(issues.items())),
    )  # fmt: skip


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
        if run and 2 * len(run) < _LONGEST_PADDING and set(run) <= {0, NOP}:
            kinds.update({base + 2 * at: "PAD" for at in range(index, stop)})
        index = stop + 1
