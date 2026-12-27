"""How far one R5900 function reaches: its branches, delay slots and jump tables, followed from its start."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import NamedTuple

from arch.mips_r5900 import Constant, branch_target, constants, flow, is_valid, jump_target, takes_frame, written
from formats.ps2 import Ps2Part

_LOOK_BACK = 48  # instructions between the check of a switch and its jump
_LARGEST = 0x40000
_SYSTEM = frozenset((0x42000001, 0x42000002, 0x42000006, 0x42000008, 0x42000018))  # tlb*, eret


class Table(NamedTuple):
    """A `switch`. `lowest` is the instruction that takes the lowest case away, or 0."""

    jump: int
    va: int
    count: int
    lowest: int
    targets: tuple[int, ...]
    is_bounded: bool = True


@dataclass
class Walk:
    """`end` is behind the last instruction that can be reached. `faults` say why it may be wrong."""

    start: int
    end: int = 0
    calls: list[tuple[int, int]] = field(default_factory=list)  # (from, to)
    leaves: list[tuple[int, int]] = field(default_factory=list)  # jumps out of it, also branches
    tables: list[Table] = field(default_factory=list)
    faults: list[str] = field(default_factory=list)
    returns: int = 0
    reached: set[int] = field(default_factory=set, repr=False)
    ran_into: int = 0  # the known start that it ran into without a jump
    aimed: set[int] = field(default_factory=set, repr=False)  # what its own branches lead to
    signs: set[str] = field(default_factory=set)  # instructions that no compiler writes


class Code:
    """The words of one range of a part, and where functions are known to start in it."""

    def __init__(self, part: Ps2Part, start: int, end: int) -> None:
        self.part, self.start, self.end = part, start, end
        self.words = part.words(start, end)

    def word(self, va: int) -> int:
        return self.words[(va - self.start) // 4]

    def span(self, start: int, end: int) -> list[int]:
        return self.words[(start - self.start) // 4 : (end - self.start) // 4]

    def __contains__(self, va: int) -> bool:
        return self.start <= va < self.end and not va & 3


def is_indexed(code: Code, start: int, jump: int) -> bool:
    """Whether the address of a `jr` was loaded from a place that an addition gives, as from a table."""
    words = code.span(max(start, jump - 4 * _LOOK_BACK), jump)
    register = code.word(jump) >> 21 & 31
    at = next((i for i in range(len(words) - 1, -1, -1) if written(words[i]) == register), None)
    if at is None or words[at] >> 26 != 35:
        return False
    base = words[at] >> 21 & 31
    made = next((word for word in reversed(words[:at]) if written(word) == base), 0)
    return made >> 26 == 0 and made & 63 in (0x21, 0x2D) and bool(made >> 21 & 31 and made >> 16 & 31)


def _picks_function(code: Code, start: int, jump: int) -> bool:
    """Whether the table holds the addresses of other functions, so that this is the last call."""
    pairs = sorted(constants(code.span(max(start, jump - 4 * _LOOK_BACK), jump)), key=lambda c: -c.low)
    for va in (pair.value for pair in pairs):
        if not va & 3 and code.part.va <= va <= code.part.stored_end - 4:
            entry = code.part.words(va, va + 4)[0]
            if entry in code and not entry & 7:
                return entry < start or entry - start >= _LARGEST or takes_frame(code.word(entry))
    return False


def jump_table(code: Code, start: int, jump: int, limit: int) -> Table | None:
    """The table of `jr` at `jump`: as many addresses in the function as the comparison allows."""
    first = max(start, jump - 4 * _LOOK_BACK)
    words = code.words[(first - code.start) // 4 : (jump - code.start) // 4 + 2]
    bound = next((at for at in range(len(words) - 1, -1, -1) if words[at] >> 26 == 11), None)
    pairs = sorted(constants(words), key=lambda c: -c.low)
    if bound is None:
        return _unbounded(code, start, jump, limit, pairs)
    count, index = words[bound] & 0xFFFF, words[bound] >> 21 & 31
    for pair in pairs:
        va = pair.value
        if va % 4 or not 0 < count <= 2048 or not code.part.va <= va <= code.part.stored_end - 4 * count:
            continue
        targets = tuple(code.part.words(va, va + 4 * count))
        if all(start <= t < min(limit, start + _LARGEST) and not t & 3 for t in targets):
            before = (w for w in reversed(words[:bound]) if written(w) == index)
            lowest = next(before, 0)
            is_offset = lowest >> 26 in (8, 9) and lowest >> 21 & 31 and lowest & 0x8000
            return Table(jump, va, count, lowest if is_offset else 0, targets)
    return _unbounded(code, start, jump, limit, pairs)


def _unbounded(code: Code, start: int, jump: int, limit: int, pairs: list[Constant]) -> Table | None:
    """A table whose size no comparison gives: as many addresses in the function as follow each other."""
    for pair in pairs:
        va, targets = pair.value, []
        while not va & 3 and code.part.va <= va <= code.part.stored_end - 4 and len(targets) < 1024:
            target = code.part.words(va, va + 4)[0]
            if not start < target < min(limit, start + _LARGEST) or target & 3:
                break
            targets.append(target)
            va += 4
        if len(targets) > 1:
            return Table(jump, pair.value, len(targets), 0, tuple(targets), False)
    return None


def walk(code: Code, start: int, limit: int) -> Walk:
    """Follow every path from `start`. `limit` is the next address where a function surely starts."""
    found = Walk(start, start)
    todo, seen, high = [start], found.reached, start
    while todo:
        va = todo.pop()
        while va not in seen:
            if va >= limit:
                found.ran_into = va
                break
            word = code.word(va) if va in code else 0xFFFFFFFF
            if not is_valid(word):
                found.faults.append(f"no instruction at {va:#x}")
                break
            seen.add(va)
            high = max(high, va + 4)
            kind = flow(word)
            if word >> 26 == 47 or word in _SYSTEM:
                found.signs.add("cache" if word >> 26 == 47 else "system")
            if not kind:
                va += 4
                continue
            if kind == "stop":
                break
            slot = va + 4
            if slot >= limit or slot not in code or not is_valid(code.word(slot)):
                found.faults.append(f"no delay slot at {slot:#x}")
                break
            seen.add(slot)
            high = max(high, va + 8)
            if kind in ("branch", "goto"):
                target = branch_target(word, va)
                if start <= target < limit:
                    todo.append(target)
                    found.aimed.add(target)
                else:
                    found.leaves.append((va, target))
            elif kind == "jump":
                target = jump_target(word, va)
                if start < target < limit and target in seen:
                    todo.append(target)
                    found.aimed.add(target)
                else:
                    found.leaves.append((va, target))
            elif kind == "call":
                if word >> 26 == 3:
                    found.calls.append((va, jump_target(word, va)))
                elif word >> 26 == 1:
                    found.calls.append((va, branch_target(word, va)))
            elif kind == "return":
                found.returns += 1
            elif kind == "computed":
                table = jump_table(code, start, va, limit)
                if table:
                    found.tables.append(table)
                    todo += table.targets
                    found.aimed.update(table.targets)
                elif is_indexed(code, start, va) and not _picks_function(code, start, va):
                    found.faults.append(f"the table of the jump at {va:#x} was not found")
                else:
                    found.leaves.append((va, 0))
            if kind in ("branch", "call"):
                va += 8
                continue
            break
    found.end = _without_fill(code, found, high) if found.ran_into else high
    return found


def _without_fill(code: Code, found: Walk, end: int) -> int:
    """The end of a function whose last call or system call does not come back."""
    while end - 4 > found.start and not code.word(end - 4) and end - 4 not in found.aimed:
        end -= 4
    return end + 4 if flow(code.word(end - 4)) == "call" else end
