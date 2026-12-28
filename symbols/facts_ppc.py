"""Facts of 32-bit PowerPC functions: GameCube, Wii and Mac."""
from __future__ import annotations

import struct
from typing import Mapping

from symbols.function_facts import Extractor, Notes
from symbols.readers.rtti import Memory

_LOGICAL = frozenset({20, 21, 23, 25, 26, 27, 28, 29, 31})  # these put the result in rA
_INTO_FLOAT_OR_MEMORY = frozenset({36, 37, 38, 39, 44, 45, 47, *range(48, 56)})
_WITH_UPDATE = frozenset({33, 35, 37, 39, 41, 43, 45, 49, 51, 53, 55})

_BLR = 0x4E800020
# Upper halves of the one instruction before `blr`: li r3; loads from r3 into r3 or f1; addi r3,r3.
_LEAVES = {
    "const": (0x3860,), "get": (0x8063, 0xA063, 0x8863, 0xA863, 0xC023), "member": (0x3863,),
}  # fmt: skip


def _signed(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


class _Reader:
    """One function. `known` holds registers with a known value. `partial` holds those that an
    `addis` moved by a known distance from an unknown place, the first half of a long offset."""

    def __init__(self, memory: Memory, fixed: Mapping[int, int], notes: Notes) -> None:
        self.memory, self.fixed, self.notes = memory, fixed, notes
        self.known, self.partial = dict(fixed), {}
        self.loaded: dict[int, int] = {}  # pointers from the table of contents, not yet noted

    def run(self, code: bytes, va: int) -> None:
        end = va + len(code)
        for index, (word,) in enumerate(struct.iter_unpack(">I", code[: len(code) & ~3])):
            opcode = word >> 26
            if opcode == 18:
                shape = self._branch(word, va + 4 * index, va, end)
            elif opcode in (14, 15, 24):
                shape = self._add(word, opcode)
            elif 32 <= opcode < 56:
                shape = self._access(word, opcode)
            else:
                self._other(word, opcode)
                shape = word
            self.notes.shape.append(f"{shape:x}")
        for register in list(self.loaded):
            self._forget(register)

    def _forget(self, register: int) -> None:
        """The register gets another value. A pointer that nothing was added to was meant itself;
        otherwise it was the start of a pool of constants."""
        if value := self.loaded.pop(register, None):
            self.notes.address(value)
        self.known.pop(register, None)
        self.partial.pop(register, None)

    def _branch(self, word: int, at: int, start: int, end: int) -> int:
        distance = (word & 0x03FFFFFC) - (0x04000000 if word & 0x02000000 else 0)
        place = distance if word & 2 else at + distance
        if not word & 1 and start <= place < end:
            return word
        self.notes.calls.append(place)
        for register in [r for r in (*self.known, *self.partial) if r < 13 and r != 2]:
            self._forget(register)
        return word & 0xFC000003

    def _add(self, word: int, opcode: int) -> int:
        target, base, low = word >> 21 & 31, word >> 16 & 31, word & 0xFFFF
        if opcode == 24:  # ori rA,rS
            target, base = base, target
        step = low << 16 if opcode == 15 else low if opcode == 24 else _signed(low)
        if base == 0 and opcode != 24:
            self._forget(target)
            if opcode == 15:
                self.known[target] = step
                return word & 0xFFFF0000
            self.notes.number(step & 0xFFFFFFFF)
            return word
        value = self.known.get(base)
        self.loaded.pop(base, None)
        self._forget(target)
        if value is None:
            if opcode == 15:
                self.partial[target] = step
            return word
        value = (value | step if opcode == 24 else value + step) & 0xFFFFFFFF
        if opcode != 15 and not self.notes.address(value):
            self.notes.number(value)
        self.known[target] = value
        return word & 0xFFFF0000

    def _access(self, word: int, opcode: int) -> int:
        target, base, low = word >> 21 & 31, word >> 16 & 31, word & 0xFFFF
        place, shape = self.known.get(base), word
        if place is not None and base:
            place = (place + _signed(low)) & 0xFFFFFFFF
            shape &= 0xFFFF0000
            if opcode in (48, 50):  # lfs, lfd
                self.loaded.pop(base, None)
                self.notes.load_float(place, 4 if opcode == 48 else 8)
        elif base in self.partial:
            self.notes.number((self.partial[base] + _signed(low)) & 0xFFFFFFFF)
        elif low >= 0x100 and base != 1:
            self.notes.number(_signed(low) & 0xFFFFFFFF)
        if opcode not in _INTO_FLOAT_OR_MEMORY:
            self._forget(target)
            # Only the table of contents holds pointers that the code never changes.
            if opcode == 32 and base == 2 in self.fixed and place is not None:
                if value := self.memory.word(place):
                    self.known[target] = self.loaded[target] = value
        if opcode in _WITH_UPDATE:
            self._forget(base)
        return shape

    def _other(self, word: int, opcode: int) -> None:
        target, base, low = word >> 21 & 31, word >> 16 & 31, word & 0xFFFF
        if opcode in (10, 11):  # cmplwi, cmpwi
            self.notes.number(low if opcode == 10 else _signed(low) & 0xFFFFFFFF)
            return
        if opcode in (16, 17, 19) or opcode >= 56:
            return
        if opcode in _LOGICAL:
            self._forget(base)
        self._forget(target)


def _leaf(code: bytes, memory: Memory, fixed: Mapping[int, int]) -> str:
    words = struct.unpack(f">{len(code) // 4}I", code[: len(code) & ~3])
    if words[-1:] != (_BLR,):
        return ""
    if len(words) == 1:
        return "empty"
    top, low = words[0] >> 16, _signed(words[0] & 0xFFFF)
    if len(words) == 2:
        for kind, tops in _LEAVES.items():
            if top in tops:
                return f"{kind} {low}"
    if len(words) == 3 and top == 0x8062 and 2 in fixed and words[1] >> 16 == 0xC023:
        place = memory.word(fixed[2] + low)  # lwz r3,d(r2); lfs f1,d(r3)
        bits = memory.number((place or 0) + _signed(words[1] & 0xFFFF))
        return f"float {bits}"
    return ""


def ppc_reader(memory: Memory, fixed: Mapping[int, int]) -> Extractor:
    """`fixed` gives the registers that hold one address in the whole program."""

    def read(code: bytes, va: int, notes: Notes) -> None:
        _Reader(memory, fixed, notes).run(code, va)
        if len(code) <= 12:
            notes.leaf = _leaf(code, memory, fixed)

    return read
