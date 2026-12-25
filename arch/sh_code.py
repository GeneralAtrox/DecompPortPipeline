"""SuperH code: branches, loads from literal pools, and the switch tables between instructions.

A load from a literal pool only reaches forward. So one pass from the start of a function meets
every load before the pool it reads, and can leave the pools out of the decoding.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Callable, Literal, NamedTuple, Sequence

from arch.sh_values import Values, written

NOP, RTS, RTE = 0x0009, 0x000B, 0x002B


def sign_extend(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


class Branch(NamedTuple):
    kind: Literal["bra", "bsr", "bt", "bf", "bt.s", "bf.s", "braf", "bsrf", "jmp", "jsr", "rts", "rte"]
    delayed: bool
    target: int | None  # None where a register holds it
    register: int | None = None

    @property
    def is_call(self) -> bool:
        return self.kind in ("bsr", "bsrf", "jsr")

    @property
    def falls_through(self) -> bool:
        return self.is_call or self.kind[:2] in ("bt", "bf")


_CONDITIONAL = {0x8900: "bt", 0x8B00: "bf", 0x8D00: "bt.s", 0x8F00: "bf.s"}
_BY_REGISTER = {0x0023: "braf", 0x0003: "bsrf", 0x402B: "jmp", 0x400B: "jsr"}


def branch_of(word: int, pc: int) -> Branch | None:
    """The branch that `word` is at `pc`, or None. `trapa` is no branch here: it returns."""
    if word in (RTS, RTE):
        return Branch("rts" if word == RTS else "rte", True, None)
    if kind := _CONDITIONAL.get(word & 0xFF00):
        return Branch(kind, kind.endswith(".s"), pc + 4 + 2 * sign_extend(word, 8))
    if word >> 12 in (0xA, 0xB):
        kind = "bra" if word >> 12 == 0xA else "bsr"
        return Branch(kind, True, pc + 4 + 2 * sign_extend(word, 12))
    if kind := _BY_REGISTER.get(word & 0xF0FF):
        return Branch(kind, True, None, word >> 8 & 15)
    return None


class PoolLoad(NamedTuple):
    kind: Literal["mov.w", "mov.l", "mova"]
    register: int
    address: int
    width: int  # 0 for `mova`, which reads nothing


def pool_load(word: int, pc: int) -> PoolLoad | None:
    """The PC-relative load or `mova` that `word` is at `pc`. Only the longword forms round the
    address down to a multiple of four."""
    distance = word & 0xFF
    if word >> 12 == 0x9:
        return PoolLoad("mov.w", word >> 8 & 15, pc + 4 + 2 * distance, 2)
    if word >> 12 == 0xD:
        return PoolLoad("mov.l", word >> 8 & 15, (pc + 4 & ~3) + 4 * distance, 4)
    if word >> 8 == 0xC7:
        return PoolLoad("mova", 0, (pc + 4 & ~3) + 4 * distance, 0)
    return None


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


Reader = Callable[[int, int], "int | None"]  # (address, width) -> unsigned value, None outside


def reader_of(code: bytes, base: int, endian: str) -> Reader:
    order = "big" if endian == ">" else "little"

    def read(address: int, width: int) -> int | None:
        at = address - base
        return int.from_bytes(code[at : at + width], order) if 0 <= at <= len(code) - width else None

    return read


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

    def __init__(self, read: Reader) -> None:
        self._read, self._held, self._values = read, {}, Values()
        self._branch: Branch | None = None  # the last one
        self._slot: int | None = None  # the delay slot of the last call, which runs before it

    def _copy(self) -> DispatchTracker:
        other = DispatchTracker(self._read)
        other._held, other._values, other._slot = dict(self._held), self._values.copy(), self._slot
        return other

    def went(self, is_taken: bool) -> DispatchTracker:
        """What holds behind the last branch, where it is taken or not."""
        other, kind = self._copy(), self._branch.kind[:2] if self._branch else ""
        if kind in ("bt", "bf"):
            other._values.answer(is_taken == (kind == "bt"))
        return other

    def forget(self) -> None:
        """Go on behind the last branch, at code that is reached from somewhere unknown."""
        self._values.forget()
        if self._branch and self._branch.kind in ("braf", "jmp"):
            self._held = {}

    def meet(self, other: DispatchTracker, pc: int) -> bool:
        """Keep only what holds as well where `other` comes to `pc`. Whether that is less."""
        held = {number: found for number, found in self._held.items() if other._held.get(number) == found}
        is_less, self._held = len(held) < len(self._held), held
        return self._values.meet(other._values, pc) or is_less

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


@dataclass
class Sweep:
    """One pass over some code: `data` has the offsets of the halfwords that hold no code."""

    insns: list[tuple[int, int]] = field(default_factory=list)
    data: set[int] = field(default_factory=set)
    tables: list[Table] = field(default_factory=list)


def halfwords(code: bytes, endian: str) -> tuple[int, ...]:
    whole = len(code) & ~1
    return struct.unpack(f"{endian}{whole // 2}H", code[:whole])


def sweep(code: bytes, base: int, endian: str, data: Sequence[int] = ()) -> Sweep:
    """Every instruction from the start on, without the pools and the tables of switches; `data`
    are offsets known to hold no code. A branch forward takes along what holds on its way."""
    words, found = halfwords(code, endian), Sweep(data={offset & ~1 for offset in data})
    read = reader_of(code, base, endian)
    tracker, coming = DispatchTracker(read), {}
    turn: tuple[int, Branch, Sequence[int]] | None = None  # a branch, from where on, and its targets
    is_reached = True  # by the instruction before

    def send(targets: Sequence[int], way: DispatchTracker, after: int) -> None:
        for offset in {target - base for target in targets if target - base >= after}:
            if offset in coming:
                coming[offset].meet(way, base + offset)
            else:
                coming[offset] = way.went(True)

    for index, word in enumerate(words):
        offset = 2 * index
        if offset in found.data:
            continue
        if turn and offset >= turn[0]:
            send(turn[2], tracker.went(True), offset)
            is_reached, turn = turn[1].falls_through, None
            if is_reached:
                tracker = tracker.went(False)
            else:
                tracker.forget()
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
        if dispatch and (table := read_table(dispatch, read, base, base + len(code))):
            found.tables.append(table)
            found.data.update(range(table.address - base & ~1, table.end - base, 2))
            targets += table.targets
        if branch := branch_of(word, base + offset):
            if branch.target is not None and not branch.is_call:
                targets.append(branch.target)
            turn = offset + (4 if branch.delayed else 2), branch, targets
    return found
