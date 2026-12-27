"""SuperH code: the switch tables between instructions, and what each function consists of.

A load from a literal pool only reaches forward. So one pass from the start of a function meets
every load before the pool it reads, and can leave the pools out of the decoding. How large a switch
is may also depend on what comes back from further down, so that is found by following the branches.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from heapq import heappop, heappush
from typing import Literal, NamedTuple, Sequence

from arch.sh_insns import Branch, Reader, behind_padding, branch_of, halfwords, pool_load, reader_of, sign_extend
from arch.sh_values import Values, written

_STARTS_BACK = 16  # how many starts in front of a switch are asked whether they lead to it
_MOST_VISITS = 40  # of one instruction; then nothing counts there any more, so that `follow` ends

class Dispatch(NamedTuple):
    """A jump through a table. `base` is what an entry counts from; None for a table of addresses.
    `bound` is the number of entries that the comparison before it allows, where one is found."""

    jump: int
    table: int
    width: int
    is_signed: bool
    base: int | None
    bound: int | None


class Table(NamedTuple):
    jump: int
    address: int
    width: int
    is_pointers: bool
    targets: tuple[int, ...]

    @property
    def end(self) -> int:
        return self.address + self.width * len(self.targets)


class _Held(NamedTuple):
    """What a register has: a `number`, a `table`'s address, a `cell` in it, an `entry` that was
    loaded from it, or the `target` that comes of adding the table's address to an entry."""

    kind: Literal["number", "table", "cell", "entry", "target"]
    value: int
    width: int = 0
    is_signed: bool = True
    index: int = -1  # the number of the value that chose the cell


class DispatchTracker:
    """Follows registers from one instruction to the next and says when one jumps by a table:

    - SHC, GCC 2.9: `mova T,r0; mov.w @(r0,r1),r1; braf r1`, counted from behind the jump
    - GCC 2.6, 2.7: `mova T,r0; mov.w @(r0,r1),r1; add r1,r0; jmp @r0`, counted from the table;
      a table too far for `mova` has its address in a literal pool
    - either: `mov.l @(r0,r1),r1; jmp @r1`, a table of addresses

    A comparison limits the table only if it was about the value that chooses the entry, and only
    on the way where a branch found its T bit to be 0. After `step` of a branch, and of its delay
    slot, `went` is how each of its ways goes on.
    """

    def __init__(self, read: Reader, entry: int, values: Values | None = None) -> None:
        self._read, self._values = read, values or Values()
        self._held: dict[int, _Held] = {}
        self._branch: Branch | None = None  # the last one
        self._slot: int | None = None  # the delay slot of the last call, which runs before it
        self.entries = frozenset({entry})  # the unknown ways in from which this place is reached

    def _copy(self) -> DispatchTracker:
        other = DispatchTracker(self._read, 0, self._values.copy())
        other._held, other._slot, other.entries = dict(self._held), self._slot, self.entries
        return other

    def fresh(self, entry: int) -> DispatchTracker:
        """For code at `entry` that is reached from somewhere unknown, so with unknown registers."""
        return DispatchTracker(self._read, entry, self._values.fresh())

    def is_like(self, other: DispatchTracker) -> bool:
        return self._held == other._held and self._values.is_like(other._values)

    def went(self, is_taken: bool) -> DispatchTracker:
        """What holds behind the last branch, where it is taken or not."""
        other, kind = self._copy(), self._branch.kind[:2] if self._branch else ""
        if kind in ("bt", "bf"):
            other._values.answer(is_taken == (kind == "bt"))
        return other

    def meet(self, other: DispatchTracker, pc: int) -> None:
        """Keep only what holds as well where `other` comes to `pc`. An entry of the same table
        stays one, whatever chose it on either way."""
        same = {}
        for number, held in self._held.items():
            theirs = other._held.get(number)
            if theirs and held == theirs._replace(index=held.index):
                same[number] = held.index, theirs.index
        chosen = {number: pair for number, pair in same.items() if min(pair) >= 0}
        indexes = self._values.meet(other._values, pc, chosen)
        self._held = {
            number: self._held[number]._replace(index=indexes.get(number, -1)) for number in same
        }
        self.entries |= other.entries

    def _call(self, pc: int) -> None:
        self._held = {number: held for number, held in self._held.items() if number > 7}
        self._values.call(pc)

    def step(self, pc: int, word: int) -> Dispatch | None:
        branch = branch_of(word, pc)
        if branch:
            self._branch, held = branch, self._held.get(branch.register)
            self._values.ask()
            if branch.is_call:
                self._call(pc)
                self._slot = pc + 2
            if branch.kind not in ("braf", "jmp") or held is None:
                return None
            bound = self._values.entries(held.index, held.width) if held.index >= 0 else None
            if held.kind == "entry" and (branch.kind == "braf" or held.width == 4):
                base = pc + 4 if branch.kind == "braf" else None
                return Dispatch(pc, held.value, held.width, held.is_signed, base, bound)
            if held.kind == "target" and branch.kind == "jmp":
                return Dispatch(pc, held.value, held.width, held.is_signed, held.value, bound)
            return None
        n, m = word >> 8 & 15, word >> 4 & 15
        left, right = self._held.get(n), self._held.get(m)
        changed = written(word)
        found = None if changed is None else self._result(pc, word, left, right)
        self._values.step(pc, word, right.value if right and right.kind == "number" else None)
        if changed is not None:
            self._held.pop(changed, None)
            if found:
                self._held[changed] = found
        if pc == self._slot:
            self._call(pc)
        return None

    def _result(self, pc: int, word: int, left: _Held | None, right: _Held | None) -> _Held | None:
        high, low, load = word >> 12, word & 15, pool_load(word, pc)
        if high == 0xE:
            return _Held("number", sign_extend(word, 8))
        if load:
            if load.kind == "mova":
                return _Held("table", load.address)
            value = self._read(load.address, load.width)
            if value is None or load.kind == "mov.w":
                return None if value is None else _Held("number", sign_extend(value, 16))
            return _Held("table", value)
        if high == 6 and low == 3:
            return right
        if high == 6 and low in (0xC, 0xD, 0xE, 0xF) and right and right.kind == "entry":
            return right._replace(is_signed=low > 0xD)
        if high == 6 and low < 3 and right and right.kind == "cell":
            return _Held("entry", right.value, 1 << low, index=right.index)
        if high == 0 and low in (0xC, 0xD, 0xE):  # mov.b/w/l @(r0,Rm),Rn
            m = word >> 4 & 15
            for number, other in ((m, 0), (0, m)):
                if (held := self._held.get(number)) and held.kind == "table":
                    return _Held("entry", held.value, 1 << low - 0xC, index=self._values.of(other))
            return None
        if high == 3 and low == 0xC:
            kinds = {held.kind: held for held in (left, right) if held}
            if "table" in kinds and "entry" in kinds:
                same = kinds["table"].value == kinds["entry"].value
                return kinds["entry"]._replace(kind="target") if same else None
            if "table" in kinds:
                other = word >> 4 & 15 if left is kinds["table"] else word >> 8 & 15
                return _Held("cell", kinds["table"].value, index=self._values.of(other))
        return None


def read_table(dispatch: Dispatch, read: Reader, start: int, end: int) -> Table | None:
    """The table's entries, or None if it is not within the code from `start` to `end`. Without a
    known bound the table ends at the latest where the first case behind it begins."""
    at, width, targets = dispatch.table, dispatch.width, []
    if not start <= at < end or width > 1 and at % 2 or width == 4 and at % 4:
        return None
    limit = end
    while at + width <= limit and (dispatch.bound is None or len(targets) < dispatch.bound):
        value = read(at, width)
        if value is None:
            break
        if dispatch.is_signed and dispatch.base is not None:
            value = sign_extend(value, 8 * width)
        target = value + (dispatch.base or 0)
        if target % 2 or not start <= target < end:
            break
        targets.append(target)
        at += width
        limit = min(limit, target) if target > dispatch.table else limit
    if not targets:
        return None
    return Table(dispatch.jump, dispatch.table, width, dispatch.base is None, tuple(targets))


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

    def note(self, word: int, pc: int) -> None:
        if pc not in self.code and (load := pool_load(word, pc)):
            self.refs.append(PoolRef(pc, load.address, load.width))
        self.code.add(pc)


class CodeText:
    """Some code and where it runs, taken apart once for all the functions in it."""

    def __init__(self, code: bytes, base: int, endian: str) -> None:
        self.base, self.endian = base, endian
        self.words, self.read = halfwords(code, endian), reader_of(code, base, endian)
        self.end = base + 2 * len(self.words)


class _Ways:
    """What each way to an instruction brings along, and the instructions still to be read. The
    first in the code comes first, so that most ways to it are known by then."""

    def __init__(self) -> None:
        self._into: dict[int, dict[tuple[int, bool], DispatchTracker]] = {}
        self._known: dict[int, DispatchTracker] = {}
        self._visits: dict[int, int] = {}
        self._waiting: list[int] = []

    def add(self, pc: int, source: tuple[int, bool], tracker: DispatchTracker) -> None:
        """A way to `pc` from the instruction in `source`, whose branch is taken or not. It takes
        the place of what the same way brought along before."""
        ways = self._into.setdefault(pc, {})
        if source not in ways or not ways[source].is_like(tracker):
            ways[source] = tracker
            heappush(self._waiting, pc)

    def next(self) -> tuple[int, DispatchTracker] | None:
        """An instruction where something else holds than when it was last read, and what holds."""
        while self._waiting:
            pc = heappop(self._waiting)
            while self._waiting and self._waiting[0] == pc:
                heappop(self._waiting)
            first, *others = self._into[pc].values()
            tracker = first.went(False)
            for other in others:
                tracker.meet(other, pc)
            self._visits[pc] = self._visits.get(pc, 0) + 1
            if self._visits[pc] > _MOST_VISITS:
                tracker = tracker.fresh(pc)
            if pc not in self._known or not self._known[pc].is_like(tracker):
                self._known[pc] = tracker.went(False)
                return pc, tracker
        return None


def follow(text: CodeText, *entries: int, include_calls: bool = False) -> Reach:
    """Follow branches and switches from each entry, revisiting joins when their inputs change.
    Verification also protects in-slice callees, each with unknown incoming registers."""
    base, end, words, read = text.base, text.end, text.words, text.read
    reach, ways, tables = Reach(entries[0]), _Ways(), {}
    start = DispatchTracker(read, entries[0])
    for entry in entries:
        ways.add(entry, (-1, False), start.fresh(entry))
    while found := ways.next():
        pc, tracker = found
        word = words[(pc - base) // 2]
        reach.note(word, pc)
        branch, dispatch = branch_of(word, pc), tracker.step(pc, word)
        after, targets = pc + 2, []
        if branch and branch.delayed and after < end:
            slot = words[(after - base) // 2]
            reach.note(slot, after)
            reach.slots.add(after)
            if branch_of(slot, after) is None:
                tracker.step(after, slot)
            after += 2
        if dispatch and (table := read_table(dispatch, read, base, end)):
            tables[pc] = table
            targets += table.targets
        if branch and branch.target is not None:
            if branch.kind == "bsr":
                reach.calls.add(branch.target)
                if include_calls and base <= branch.target < end:
                    ways.add(branch.target, (pc, True), start.fresh(branch.target))
            elif base <= branch.target < end:
                targets.append(branch.target)
            else:
                reach.leaves.add(branch.target)
        for target in {*targets}:
            ways.add(target, (pc, True), tracker.went(True))
        if after < end and (branch is None or branch.falls_through):
            ways.add(after, (pc, False), tracker.went(False) if branch else tracker)
    reach.tables += tables.values()
    return reach


@dataclass
class Sweep:
    """One pass over some code: `data` has the offsets of the halfwords that hold no code."""

    insns: list[tuple[int, int]] = field(default_factory=list)
    data: set[int] = field(default_factory=set)
    tables: list[Table] = field(default_factory=list)


def sweep(code: bytes, base: int, endian: str, data: Sequence[int] = ()) -> Sweep:
    """Every instruction from the start on, without the pools and the tables of switches; `data`
    are offsets known to hold no code. A branch forward takes along what holds on its way. For the
    size of a switch all ways to it count, also those that come back from behind it."""
    text, found = CodeText(code, base, endian), Sweep(data={offset & ~1 for offset in data})
    read, words = text.read, text.words
    tracker, coming = DispatchTracker(read, base), {}
    followed: dict[tuple[int, ...], Reach] = {}
    begun = [base]  # where something unknown jumps to, as far as is known by then
    branches = [branch_of(word, base + 2 * index) for index, word in enumerate(words)]
    aims = {branch.target for branch in branches if branch and not branch.is_call}
    turn: tuple[int, Branch, Sequence[int]] | None = None  # a branch, from where on, and its targets
    is_reached = True  # by the instruction before

    def send(targets: Sequence[int], way: DispatchTracker, after: int) -> None:
        for offset in {target - base for target in targets if target - base >= after}:
            if offset in coming:
                coming[offset].meet(way, base + offset)
            else:
                coming[offset] = way.went(True)

    def reached(*entries: int) -> Reach:
        if entries not in followed:
            followed[entries] = follow(text, *entries)
        return followed[entries]

    def origin(entry: int) -> int:
        """The start in front whose code goes to `entry`, if only a branch further down does."""
        place = base + 2 * behind_padding(words, (entry - base) // 2)
        starts = [start for start in begun if start < entry and place in aims][-_STARTS_BACK:]
        found = (start for start in reversed(starts) if place in reached(start).code)
        return next(map(origin, found), entry)

    def table_of(dispatch: Dispatch) -> Table | None:
        tables = reached(*sorted({origin(entry) for entry in tracker.entries})).tables
        known = next((table for table in tables if table.jump == dispatch.jump), None)
        return known or read_table(dispatch, read, base, text.end)

    for index, word in enumerate(words):
        offset = 2 * index
        if offset in found.data:
            continue
        if turn and offset >= turn[0]:
            send(turn[2], tracker.went(True), offset)
            is_reached, turn = turn[1].falls_through, None
            tracker = tracker.went(False) if is_reached else tracker.fresh(base + offset)
            if not is_reached and offset not in coming:
                begun.append(base + offset)
        if other := coming.pop(offset, None):
            if turn:  # into a delay slot, and on behind it instead of with the branch
                if branch_of(word, base + offset) is None:
                    other.step(base + offset, word)
                    send((base + offset + 2,), other, offset)
            elif is_reached:
                tracker.meet(other, base + offset)
            else:
                tracker, is_reached = other, True
        found.insns.append((offset, word))
        if load := pool_load(word, base + offset):
            place = load.address - base
            found.data.update(range(place & ~1, place + load.width, 2))
        dispatch, targets = tracker.step(base + offset, word), []
        if dispatch and (table := table_of(dispatch)):
            found.tables.append(table)
            found.data.update(range(table.address - base & ~1, table.end - base, 2))
            targets += table.targets
        if branch := branches[index]:
            if branch.target is not None and not branch.is_call:
                targets.append(branch.target)
            turn = offset + (4 if branch.delayed else 2), branch, targets
    return found
