"""Which words of an Xbox 360 function are code, and which are the tables of its `switch`es.

The compiler puts a table right behind the jump that uses it, and an address such as 0x82104120
reads as a `lwz` instruction. So the code is followed from the start of the function, and at each
jump through the count register the table is worked out from the instructions that load from it.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Callable, Iterable

from arch.ppc_vmx128 import VECTOR_OPCODES, decode_vector
from formats.xenon_pe import XenonImage
from matching.x360_flow import signed, written_registers

Reader = Callable[[int, int], bytes]  # (address, size); raises ValueError where nothing is

UNREACHED, CODE, TABLE, PADDING = range(4)
_NOP, _WINDOW, _MAX_CASES = 0x60000000, 96, 4096
_LOADS = {23: 4, 87: 1, 279: 2}  # lwzx, lbzx, lhzx: the size of an entry


@dataclass(frozen=True, slots=True)
class JumpTable:
    jump_va: int
    table_va: int
    entry_size: int  # 4: addresses. 1 or 2: distances from `base`, in units of 1 << shift
    targets: tuple[int, ...]
    base: int = 0
    shift: int = 0
    is_bounded: bool = True

    @property
    def size(self) -> int:
        return self.entry_size * len(self.targets)


@dataclass(eq=False)
class CodeMap:
    start: int
    words: tuple[int, ...]
    marks: bytearray
    tables: list[JumpTable] = field(default_factory=list)
    unresolved: list[int] = field(default_factory=list)  # jumps whose table was not worked out
    tail_jumps: list[int] = field(default_factory=list)  # jumps through a pointer, out of here

    def offsets(self, mark: int) -> list[int]:
        return [4 * index for index, own in enumerate(self.marks) if own == mark]

    @property
    def table_ranges(self) -> list[range]:
        """Offsets of the tables that lie inside the function."""
        size = 4 * len(self.words)
        starts = ((table.table_va - self.start, table.size) for table in self.tables)
        return [range(at, at + length) for at, length in starts if 0 <= at < size]

    def code_words(self) -> Iterable[tuple[int, int]]:
        """(offset, word) of all that is not table or padding."""
        for index, word in enumerate(self.words):
            if self.marks[index] not in (TABLE, PADDING):
                yield 4 * index, word


# What a register holds, as far as a jump table needs to know:
#   ("const", value), ("value", number), ("scaled", inner, shift), ("load", size, table, index),
#   ("place", base, load, shift), ("masked", inner, first bit), ("memory", address, offset, epoch)
_Value = tuple


class _Registers:
    def __init__(self) -> None:
        self._serial, self._epoch = 0, 0
        self.gpr: dict[int, _Value] = {}
        self.ctr: _Value | None = None
        self.limits: dict[int, tuple[_Value, int]] = {}  # by condition field: compared, constant
        self.bounds: dict[_Value, int] = {}  # number of cases of an index

    def get(self, register: int) -> _Value:
        if register not in self.gpr:
            self.forget(register)
        return self.gpr[register]

    def forget(self, register: int) -> None:
        self._serial += 1
        self.gpr[register] = ("value", self._serial)

    def step(self, word: int, taken: bool) -> None:
        """Take account of one instruction. Memory is only followed for what a second load of the
        same local variable gives."""
        opcode, rd, ra, rb = word >> 26, word >> 21 & 31, word >> 16 & 31, word >> 11 & 31
        if opcode in (16, 18, 19) and word & 1:
            self.limits.clear()
            self.ctr = None
        elif self.limits:
            self._invalidate_comparisons(word)
        made: tuple[int, _Value] | None = None
        immediate = signed(word & 0xFFFF, 16)
        if opcode == 15 or opcode == 14 and ra:  # lis, addi; `li` makes no address
            base = ("const", 0) if ra == 0 else self.get(ra)
            if base[0] == "const":
                value = immediate << 16 if opcode == 15 else immediate
                made = rd, ("const", base[1] + value & 0xFFFFFFFF)
        elif opcode == 10 and not word >> 21 & 1:  # cmplwi
            self.limits[word >> 23 & 7] = self.get(ra), word & 0xFFFF
        elif opcode == 16 or opcode == 19 and word >> 1 & 0x3FF in (16, 528):
            self._branch(word, taken)
        elif opcode == 32:  # lwz
            made = rd, ("memory", self.get(ra), immediate, self._epoch)
        elif opcode == 21 and not word & 1:  # rlwinm rA, rS, SH, MB, ME
            shift, last, source = rb, word >> 1 & 31, self.get(rd)
            if shift + last == 31 and shift and not word >> 6 & 31:
                made = ra, ("scaled", source, shift)
            elif not shift and last == 31:  # clrlwi: a narrower index
                made = ra, ("masked", source, word >> 6 & 31)
        elif opcode == 31:
            made = self._extended(word, rd, ra, rb)
        if 36 <= opcode <= 62 and opcode not in (40, 41, 42, 43, 46, 48, 49, 50, 51, 58, 59) or (
            opcode in (16, 18, 19) and word & 1
        ):  # a store or a call
            self._epoch += 1
        for register in written_registers(word):
            self.forget(register)
        if made:
            self.gpr[made[0]] = made[1]

    def _invalidate_comparisons(self, word: int) -> None:
        """A branch can only use a comparison still present in its CR field."""
        opcode, xo, field = word >> 26, word >> 1 & 0x3FF, word >> 23 & 7
        if opcode == 31 and xo == 144:  # mtcrf, mtocrf: the high mask bit selects CR0
            for dest in range(8):
                if word & (0x80000 >> dest):
                    self.limits.pop(dest, None)
        elif (
            opcode in (10, 11)  # cmpli, cmpi
            or opcode == 31 and xo in (0, 32, 512)  # cmp, cmpl, mcrxr
            or opcode == 63 and xo in (0, 32, 64)  # fcmpu, fcmpo, mcrfs
            or opcode == 19 and xo in (0, 33, 129, 193, 225, 257, 289, 417, 449)  # mcrf, CR logical
        ):
            self.limits.pop(field, None)  # BF or the field containing BT
        elif opcode in (13, 28, 29) or opcode in (20, 21, 23, 30, 31) and word & 1:
            self.limits.pop(0, None)  # integer record forms, including stwcx. and stdcx.
        elif opcode in (59, 63) and word & 1:
            self.limits.pop(1, None)  # floating-point record forms
        elif opcode in VECTOR_OPCODES:
            vector = decode_vector(word)
            if vector and vector[0].endswith("."):  # recording AltiVec and VMX128 compares
                self.limits.pop(6, None)

    def _extended(self, word: int, rd: int, ra: int, rb: int) -> tuple[int, _Value] | None:
        extended = word >> 1 & 0x3FF
        if extended == 467 and word >> 11 & 0x3FF == 0x120:  # mtctr
            self.ctr = self.get(rd)
        elif extended == 444 and rd == rb and not word & 1:  # mr rA, rS
            return ra, self.get(rd)
        elif extended in _LOADS and ra:
            return rd, self._load(_LOADS[extended], self.get(ra), self.get(rb))
        elif extended == 266 and not word & 1:  # add
            return rd, self._sum(self.get(ra), self.get(rb))
        elif extended in (151, 183, 215, 247, 407, 439, 149, 181, 231, 663, 727):  # stores
            self._epoch += 1
        return None

    def _load(self, size: int, first: _Value, second: _Value) -> _Value:
        if first[0] != "const" or second[0] == "const" and second[1] > first[1]:
            first, second = second, first
        scale = {4: 2, 2: 1, 1: 0}[size]
        if second[0] == "scaled" and second[2] == scale and scale:
            index = second[1]
        else:
            index = second if not scale else None
        if first[0] == "const" and index is not None:
            return ("load", size, first[1], index)
        self._serial += 1
        return ("value", self._serial)

    def _sum(self, first: _Value, second: _Value) -> _Value:
        if first[0] != "const":
            first, second = second, first
        shift, inner = (second[2], second[1]) if second[0] == "scaled" else (0, second)
        if first[0] == "const" and inner[0] == "load":
            return ("place", first[1], inner, shift)
        self._serial += 1
        return ("value", self._serial)

    def _branch(self, word: int, taken: bool) -> None:
        """Only the edge leading to the dispatch proves an upper bound."""
        options, field, bit = word >> 21 & 0x1C, word >> 18 & 7, word >> 16 & 3
        if field not in self.limits or word & 1:
            return
        value, limit = self.limits[field]
        if bit == 1 and options == (4 if taken else 12):  # ble taken, bgt not taken
            self.bounds[value] = limit + 1
        elif bit == 0 and options == (12 if taken else 4):  # blt taken, bge not taken
            self.bounds[value] = limit


def _dispatch_path(words: tuple[int, ...], at: int, seen: bytearray, branches: dict[int, list[int]]):
    """Walk the unique incoming edge backwards. Stop at joins, including a default
    arm that rejoins the dispatch. Never execute the skipped arm in the register model."""
    path = []
    first = max(0, at - _WINDOW)
    while at > first:
        incoming = branches.get(at, ())
        previous = words[at - 1]
        opcode = previous >> 26
        stops = opcode == 18 and not previous & 1 or (
            opcode == 19 and previous >> 21 & 0x14 == 0x14
            and not previous & 1 and previous >> 1 & 0x3FF in (16, 528)
        )
        falls = seen[at - 1] == CODE and not stops
        if len(incoming) + falls != 1:
            break
        source = at - 1 if falls else incoming[0]
        if not first <= source < at:
            break
        path.append((words[source], not falls))
        at = source
    return reversed(path)


def _entries(read: Reader, va: int, size: int, count: int) -> tuple[int, ...]:
    return struct.unpack(f">{count}{ {4: 'I', 2: 'H', 1: 'B'}[size]}", read(va, size * count))


def _limit(state: _Registers, index: _Value) -> int | None:
    while index[0] != "const":
        if index in state.bounds:
            return state.bounds[index]
        if index[0] != "masked":
            return None
        if index[2] >= 20:  # an index of so few bits is its own limit
            return min(state.bounds.get(index[1], 1 << 32 - index[2]), 1 << 32 - index[2])
        index = index[1]
    return None


def _table(
    read: Reader, start: int, words: tuple[int, ...], at: int, seen: bytearray,
    branches: dict[int, list[int]],
) -> JumpTable | bool:
    """The table behind the jump at word `at`; False for a jump through a plain pointer, True for
    one that does load from a table but whose table is not understood."""
    state = _Registers()
    for word, taken in _dispatch_path(words, at, seen, branches):
        state.step(word, taken)
    value, jump, end = state.ctr, start + 4 * at, start + 4 * len(words)
    if value is None or value[0] not in ("load", "place"):
        return False
    base, load, shift = value[1:] if value[0] == "place" else (0, value, 0)
    _, size, table, index = load
    if (size == 4) != (value[0] == "load"):
        return True
    count = _limit(state, index)
    if not count or count > _MAX_CASES or table % size:
        return True
    stop = table + count * size
    if table < end and start < stop:
        if table < start or stop > end or CODE in seen[(table - start) // 4 : (stop - start + 3) // 4]:
            return True
    try:
        entries = _entries(read, table, size, count)
    except (ValueError, struct.error):
        return True
    targets = entries if size == 4 else tuple(base + (entry << shift) for entry in entries)
    if any(not start <= target < end or target & 3 or (table & ~3) <= target < stop
           for target in targets):
        return True
    return JumpTable(jump, table, size, targets, base, shift)


def function_size(image: XenonImage, va: int) -> int:
    """Use the unwind record or follow a leaf up to the next recorded function."""
    entry = image.pdata.at(va)
    if entry:
        return entry.function_bytes
    if image.pdata.covering(va):
        raise ValueError(f"{va:#x} is inside another function")
    after = next((begin for begin in image.pdata.begins if begin > va), None)
    section = image.section_at(va)
    limit = min(after or section.va + section.size, section.va + section.size, va + 0x10000)
    found = map_code(image.read_va, va, limit - va)
    # Code of the next function without a record is not reached from this one.
    reached = found.offsets(CODE) + [r.stop - 4 for r in found.table_ranges]
    return max(reached) + 4


def map_code(read: Reader, start: int, size: int) -> CodeMap:
    """Follow the code of the function at `start`. `read` is asked for it and for its tables."""
    if start & 3 or size & 3 or size <= 0:
        raise ValueError(f"{start:#x}+{size:#x} is not whole instructions")
    words = struct.unpack(f">{size // 4}I", read(start, size))
    found = CodeMap(start, words, bytearray(len(words)))
    branches: dict[int, list[int]] = {}
    marks, work, jumps = found.marks, [0], []
    while work or jumps:
        if not work:
            # Tables last: by now everything reached without them is known to be code.
            work += _follow_jump(found, read, jumps.pop(), branches)
            continue
        index = work.pop()
        while 0 <= index < len(words) and marks[index] == UNREACHED:
            word = words[index]
            marks[index] = CODE
            opcode, always = word >> 26, word >> 21 & 0x14 == 0x14
            if opcode in (16, 18):
                offset = signed(word & 0xFFFC, 16) if opcode == 16 else signed(word & 0x03FFFFFC, 26)
                target = ((offset & 0xFFFFFFFF) - start) // 4 if word & 2 else index + offset // 4
                if 0 <= target < len(words):
                    branches.setdefault(target, []).append(index)
                    work.append(target)
                if opcode == 18 and not word & 1:
                    break
            elif opcode == 19 and always and not word & 1:
                if word >> 1 & 0x3FF == 528:
                    jumps.append(index)
                if word >> 1 & 0x3FF in (16, 528):
                    break
            index += 1
    _revalidate_tables(found, read, branches)
    _mark_padding(found)
    return found


def _follow_jump(found: CodeMap, read: Reader, index: int, branches: dict[int, list[int]]) -> list[int]:
    table = _table(read, found.start, found.words, index, found.marks, branches)
    if not isinstance(table, JumpTable):
        (found.unresolved if table else found.tail_jumps).append(found.start + 4 * index)
        return []
    # Keep ownership provisional. A case may branch or fall through into the table.
    found.tables.append(table)
    targets = [(target - found.start) // 4 for target in dict.fromkeys(table.targets)]
    for target in targets:
        # Count this edge at joins, but never trace a guard backwards through another bctr.
        branches.setdefault(target, []).append(-1)
    return targets


def _revalidate_tables(found: CodeMap, read: Reader, branches: dict[int, list[int]]) -> None:
    """A case discovered later can enter a dispatch after its guard, even at bctr itself."""
    valid = []
    for table in found.tables:
        index = (table.jump_va - found.start) // 4
        if _table(read, found.start, found.words, index, found.marks, branches) == table:
            valid.append(table)
        else:
            found.unresolved.append(table.jump_va)
    found.tables = valid
    # Only now has _table checked each range against all reachable CODE.
    for span in found.table_ranges:
        for at in range(span.start // 4, (span.stop + 3) // 4):
            found.marks[at] = TABLE


def _mark_padding(found: CodeMap) -> None:
    for index, word in enumerate(found.words):
        if found.marks[index] == UNREACHED and word in (0, _NOP):
            found.marks[index] = PADDING
