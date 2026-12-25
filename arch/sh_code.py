"""SuperH code: branches, loads from literal pools, and the switch tables between instructions.

A load from a literal pool only reaches forward. So one pass from the start of a function meets
every load before the pool it reads, and can leave the pools out of the decoding.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Callable, Literal, NamedTuple, Sequence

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


def _writes(word: int) -> int | None:
    """The general register that an instruction changes, as far as it matters for a switch."""
    high, low = word >> 12, word & 15
    if high in (0x8, 0xC):
        return 0 if word >> 8 in (0x84, 0x85, 0xC4, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB) else None
    compares = high == 3 and low in (0, 2, 3, 6, 7) or high == 2 and low in (7, 8, 12)
    if compares or high in (0x1, 0xA, 0xB, 0xF) or high == 0 and low in (4, 5, 6):
        return None
    return None if high == 2 and low < 3 or high == 4 and word & 0xFF in (0x11, 0x15) else word >> 8 & 15


def _is_test(word: int) -> bool:
    """Whether an instruction only asks something, or sets the T bit by itself: `cmp/*`, `tst`, `dt`,
    `tas.b`, `clrt`, `sett` and `fcmp`."""
    high, low = word >> 12, word & 15
    return (
        high == 3 and low in (0, 2, 3, 6, 7) or high == 2 and low in (8, 12) or high == 15 and low in (4, 5)
        or word >> 8 in (0x88, 0xC8, 0xCC) or high == 4 and word & 0xFF in (0x10, 0x11, 0x15, 0x1B)
        or word in (0x0008, 0x0018)
    )  # fmt: skip


def _overwrites_t(word: int) -> bool:
    """Whether arithmetic, a shift or a load of `sr` changes the T bit beside its own result."""
    high, low = word >> 12, word & 15
    return (
        high == 3 and low in (4, 10, 11, 14, 15) or high == 2 and low == 7 or high == 6 and low == 10
        or high == 4 and word & 0xFF in (0x00, 0x01, 0x04, 0x05, 0x07, 0x0E, 0x20, 0x21, 0x24, 0x25)
        or word == 0x0019
    )  # fmt: skip


def _bound_of(word: int, right: _Held | None) -> int | None:
    """How many values from zero on a comparison with a constant lets through. A negative constant
    limits no index: it is no size for `cmp/ge` and `cmp/gt`, and a huge one for `cmp/hs` and `cmp/hi`."""
    if word >> 12 != 3 or word & 15 not in (2, 3, 6, 7) or right is None or right.kind != "number":
        return None
    bound = right.value + (word & 15 in (6, 7))  # cmp/hs, cmp/ge; cmp/hi, cmp/gt
    return bound if right.value >= 0 and bound > 0 else None


class _Held(NamedTuple):
    """What a register has: a `number`, a `table`'s address, a `cell` in it, an `entry` that was
    loaded from it, or the `target` that comes of adding the table's address to an entry."""

    kind: Literal["number", "table", "cell", "entry", "target"]
    value: int
    width: int = 0
    is_signed: bool = True


class DispatchTracker:
    """Follows registers from one instruction to the next and says when one jumps by a table:

    - SHC, GCC 2.9: `mova T,r0; mov.w @(r0,r1),r1; braf r1`, counted from behind the jump
    - GCC 2.6, 2.7: `mova T,r0; mov.w @(r0,r1),r1; add r1,r0; jmp @r0`, counted from the table;
      a table too far for `mova` has its address in a literal pool
    - either: `mov.l @(r0,r1),r1; jmp @r1`, a table of addresses

    A function that is called may change r0 to r7, and what was compared before says nothing after.
    Nor does a comparison say anything once there is another, or once its T bit is lost unused.
    """

    def __init__(self, read: Reader) -> None:
        self._read, self._held, self._bound = read, {}, None
        self._is_used = False  # a branch has asked for the T bit that `_bound` comes from
        self._slot: int | None = None  # the delay slot of the last call, which runs before it

    def copy(self) -> DispatchTracker:
        """For the other way that a conditional branch may go."""
        other = DispatchTracker(self._read)
        other._held, other._bound, other._slot = dict(self._held), self._bound, self._slot
        other._is_used = self._is_used
        return other

    def _call(self) -> None:
        self._held = {number: held for number, held in self._held.items() if number > 7}
        self._bound = None

    def step(self, pc: int, word: int) -> Dispatch | None:
        branch = branch_of(word, pc)
        if branch:
            held = self._held.get(branch.register)
            if branch.is_call:
                self._call()
                self._slot = pc + 2
            self._is_used |= branch.kind[:2] in ("bt", "bf")
            if branch.kind not in ("braf", "jmp"):
                return None
            bound, self._held, self._bound = self._bound, {}, None
            if held and held.kind == "entry" and (branch.kind == "braf" or held.width == 4):
                base = pc + 4 if branch.kind == "braf" else None
                return Dispatch(pc, held.value, held.width, held.is_signed, base, bound)
            if held and held.kind == "target" and branch.kind == "jmp":
                return Dispatch(pc, held.value, held.width, held.is_signed, held.value, bound)
            return None
        n, m = word >> 8 & 15, word >> 4 & 15
        left, right = self._held.get(n), self._held.get(m)
        if _is_test(word):
            self._bound, self._is_used = _bound_of(word, right), False
        elif _overwrites_t(word) and not self._is_used:
            self._bound = None
        changed = _writes(word)
        if changed is not None:
            found = self._result(pc, word, left, right)
            self._held.pop(changed, None)
            if found:
                self._held[changed] = found
        if pc == self._slot:
            self._call()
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
            return _Held("entry", right.value, 1 << low)
        if high == 0 and low in (0xC, 0xD, 0xE):  # mov.b/w/l @(r0,Rm),Rn
            tables = [h for h in (self._held.get(0), right) if h and h.kind == "table"]
            return _Held("entry", tables[-1].value, 1 << low - 0xC) if tables else None
        if high == 3 and low == 0xC:
            kinds = {held.kind: held for held in (left, right) if held}
            if "table" in kinds and "entry" in kinds:
                same = kinds["table"].value == kinds["entry"].value
                return kinds["entry"]._replace(kind="target") if same else None
            if "table" in kinds:
                return _Held("cell", kinds["table"].value)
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
    are offsets known to hold no code."""
    words, found = halfwords(code, endian), Sweep(data={offset & ~1 for offset in data})
    read = reader_of(code, base, endian)
    tracker = DispatchTracker(read)
    for index, word in enumerate(words):
        offset = 2 * index
        if offset in found.data:
            continue
        found.insns.append((offset, word))
        if load := pool_load(word, base + offset):
            place = load.address - base
            found.data.update(range(place & ~1, place + load.width, 2))
        if dispatch := tracker.step(base + offset, word):
            if table := read_table(dispatch, read, base, base + len(code)):
                found.tables.append(table)
                found.data.update(range(table.address - base & ~1, table.end - base, 2))
    return found
