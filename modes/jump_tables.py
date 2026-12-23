"""Where a PowerPC function's jumps through a register lead: the jump tables of its `switch`es.

A table is only taken as read where the code shows all of it: how its address is made, the compare
that bounds the index, and entries that each lead into the function. Anything else is None, and what
cannot be read must refuse the function: the blocks behind such a jump would be missing unseen.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence

Targets = tuple[int, ...] | None
# The bytes at an address, or None where nothing is known to be.
Read = Callable[[int, int], bytes | None]
MAX_ENTRIES = 1024
_VOLATILE = (0, *range(3, 13))
_MASK = 0xFFFFFFFF
_BY_D = frozenset({7, 8, 12, 13, 14, 15, 32, 33, 34, 35, 40, 41, 42, 43})  # these write rD
_BY_A = frozenset({20, 21, 23, *range(24, 30), 33, 35, 37, 39, 41, 43, 45, 49, 51, 53, 55})  # and these rA


def entries(read: Read, table: int, count: int | None, size: int, order: str, is_signed: bool) -> list[int] | None:
    """The numbers of a table that is known to have `count` of them."""
    if count is None or not 0 < count <= MAX_ENTRIES:
        return None
    data = read(table, count * size)
    if data is None or len(data) != count * size:
        return None
    return [int.from_bytes(data[at : at + size], order, signed=is_signed) for at in range(0, len(data), size)]


def within(targets: Sequence[int] | None, places: frozenset[int] | range) -> Targets:
    """The targets without repeats, or None unless each is the start of an instruction here."""
    if not targets or not all(target in places for target in targets):
        return None
    return tuple(dict.fromkeys(targets))


class _Walk:
    """What the registers hold on the way down the text. A value is `("at", n)`, a known address;
    `("near", n)`, that address and an index; or `("entry", n)`, a word of the table at `n`."""

    def __init__(self, read: Read, registers: Mapping[int, int]) -> None:
        self.read = read
        self.r: dict[int, tuple[str, int]] = {number: ("at", value) for number, value in registers.items()}
        self.special: dict[int, tuple[str, int] | None] = {}
        self.compared: dict[int, int] = {}  # by condition field: the number an index was held against
        self.count: int | None = None  # what the last branch on a condition leaves for the index

    def _known(self, number: int) -> int | None:
        kind, value = self.r.get(number, ("", 0))
        return value if kind == "at" else None

    def _sum(self, a: int, b: int) -> tuple[str, int] | None:
        """The address in two registers together, of which at least one is known."""
        held = [self.r.get(number) for number in (a, b)]
        known = [value for value in held if value and value[0] in ("at", "near")]
        if not known or any(value and value[0] == "entry" for value in held):
            return None
        kind = "at" if [value[0] for value in known] == ["at", "at"] else "near"
        return kind, sum(value for _, value in known) & _MASK

    def step(self, word: int) -> None:
        opcode, d, a, b = word >> 26, word >> 21 & 31, word >> 16 & 31, word >> 11 & 31
        code, found, to = word >> 1 & 0x3FF, None, d
        near = (word & 0xFFFF ^ 0x8000) - 0x8000
        if opcode in (14, 15):  # addi, addis
            kind, value = self.r.get(a, ("", 0)) if a else ("at", 0)
            if kind in ("at", "near"):
                found = kind, value + (near << 16 if opcode == 15 else near) & _MASK
        elif opcode == 24 and self._known(d) is not None:  # ori
            found, to = ("at", self._known(d) | word & 0xFFFF), a
        elif opcode == 32 and self.r.get(a, ("",))[0] == "near":  # lwz
            found = "entry", self.r[a][1] + near & _MASK
        elif opcode == 31 and code == 266:  # add
            found = self._sum(a, b)
        elif opcode == 31 and code == 23 and a:  # lwzx
            held = [value for value in map(self._known, (a, b)) if value is not None]
            place = self._sum(a, b)
            if len(held) == 2 and min(held) < 0x8000:  # an index that was 0 further up, as in a loop
                place = "near", max(held)
            found = ("entry", place[1]) if place and place[0] == "near" else None
        elif opcode == 31 and code == 444 and d == b:  # mr
            found, to = self.r.get(d), a
        elif opcode == 31 and code == 467:  # mtlr, mtctr
            self.special[a | b << 5] = self.r.get(d)
            return
        self._conditions(word, opcode, code)
        self._forget(word, opcode, code)
        if found:
            self.r[to] = found

    def _conditions(self, word: int, opcode: int, code: int) -> None:
        field = word >> 23 & 7
        if opcode == 10:  # cmplwi
            self.compared[field] = word & 0xFFFF
        elif opcode == 11 or opcode == 31 and code in (0, 32):
            self.compared.pop(field, None)
        elif opcode in (13, 28, 29) or word & 1 and opcode in (20, 21, 23, 31):
            self.compared.pop(0, None)
        elif opcode == 16 or opcode == 19 and code == 16 and word >> 21 & 0x14 != 0x14:
            options, bit = word >> 21 & 31, word >> 16 & 31
            limit = self.compared.get(bit // 4) if options & 4 else None
            more = {0: 0, 1: 1}.get(bit % 4)  # below the number, or not above it
            self.count = None if limit is None or more is None else limit + more

    def _forget(self, word: int, opcode: int, code: int) -> None:
        d, a = word >> 21 & 31, word >> 16 & 31
        lost: list[int] = []
        if opcode == 18 and word & 1:
            lost, self.special, self.compared = list(_VOLATILE), {}, {}
        elif opcode == 46:
            lost = list(range(d, 32))
        elif opcode == 31:
            lost = [d] if code in (23, 266) else [d, a]
        else:
            lost = [d] * (opcode in _BY_D) + [a] * (opcode in _BY_A)
        for number in lost:
            self.r.pop(number, None)


def ppc_jumps(
    va: int, words: Sequence[int], read: Read, registers: Mapping[int, int] | None = None
) -> dict[int, Targets]:
    """Where each jump through CTR, or through LR with a table's word in it, leads to. `registers`
    are those that a program never changes, r2 and r13."""
    walk, found = _Walk(read, registers or {}), {}
    inside = range(va, va + 4 * len(words), 4)
    for at, word in zip(inside, words):
        code = word >> 1 & 0x3FF
        if word >> 26 == 19 and code in (16, 528) and not word & 1:
            kind, table = walk.special.get(9 if code == 528 else 8) or ("", 0)
            if code == 528 or kind == "entry":
                listed = entries(read, table, walk.count, 4, "big", False) if kind == "entry" else None
                found[at] = within(listed, inside)
        walk.step(word)
    return found
