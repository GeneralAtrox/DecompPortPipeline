"""Whether a 32-bit PowerPC function still has the address that its caller wants it to return to.

`ppc_flow` asks. The caller's address is in LR at first. `mflr` copies it, the one word above the
caller's stack pointer keeps it, as the ABI says, and `mtlr` puts it back. So a `Frame` follows it
through registers and that word, and with it the stack pointer and its copies, as the word is reached
from all of them. What a `Frame` has nothing of may be anything, such as a sum or a loaded word.
"""
from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

CTR, LR = 32, 33  # as registers, behind r0 to r31
RETURN = "the caller's address"
_SAVED, _CHAIN = 34, 35  # the word that keeps it, and the one at r1, with the caller's stack pointer
_SAVED_AT = 4  # from the caller's stack pointer
_SP = 1
_LWZ, _STW, _STWU, _ADDI = 32, 36, 37, 14
_WIDTHS = {
    36: 4, 37: 4, 38: 1, 39: 1, 44: 2, 45: 2, 52: 4, 53: 4, 54: 8, 55: 8, 60: 8, 61: 8,
}  # of what a store writes; `stmw` has its own
_MFLR, _MTLR, _MOVE_BITS = 0x7C0802A6, 0x7C0803A6, 0xFC1FFFFF
_OR, _STWUX = 444, 183
Value = str | int | tuple[int]  # RETURN, the place behind a call, or a distance from the caller's r1


class Frame:
    """What is known ahead of one instruction. It never changes."""

    __slots__ = ("_known",)

    def __init__(self, known: Mapping[int, Value]) -> None:
        self._known = MappingProxyType(dict(known))

    @classmethod
    def at_entry(cls) -> Frame:
        return cls({_SP: (0,), LR: RETURN})

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Frame) and self._known == other._known

    __hash__ = None  # type: ignore[assignment]

    @property
    def link(self) -> str | int | None:
        """RETURN, the place behind the call inside the function that set LR, or None for neither."""
        value = self._known.get(LR)
        return None if isinstance(value, tuple) else value

    def common(self, other: Frame) -> Frame:
        """What holds on both of two ways."""
        if self._known == other._known:
            return self
        return Frame({at: value for at, value in self._known.items() if other._known.get(at) == value})

    def with_link(self, place: int) -> Frame:
        return Frame({**self._known, LR: place})

    def called(self) -> Frame:
        """Behind a function that was called, which saves its own address over the stack pointer."""
        stack = self._known.get(_SP)
        if _SAVED in self._known and isinstance(stack, tuple) and stack[0] >= 0:
            return Frame({at: value for at, value in self._known.items() if at != _SAVED})
        return self

    def behind(self, word: int, writes: frozenset[int], is_relocated: bool) -> Frame:
        """What is known behind an instruction that `writes` these registers."""
        opcode = word >> 26
        is_store = opcode in _WIDTHS or opcode == 47
        if not is_store and writes.isdisjoint(self._known) and not self._copies(word):
            return self
        known = {at: value for at, value in self._known.items() if at not in writes}
        if _SP in writes:
            known.pop(_CHAIN, None)
        if is_store:
            self._store(word, known)
        elif not is_relocated or opcode == 31:
            self._copy(word, known)
        return Frame({at: value for at, value in known.items() if value is not None})

    def _copies(self, word: int) -> bool:
        return word >> 26 in (_LWZ, _ADDI, 31)

    def _copy(self, word: int, known: dict[int, Value | None]) -> None:
        """What an instruction puts where, that is known and is no store with a distance."""
        old, opcode = self._known.get, word >> 26
        first, second, third = word >> 21 & 31, word >> 16 & 31, word >> 11 & 31
        distance = _signed(word & 0xFFFF)
        if word & _MOVE_BITS == _MFLR:
            known[first] = old(LR)
        elif word & _MOVE_BITS == _MTLR:
            known[LR] = old(first)
        elif opcode == 31 and word >> 1 & 0x3FF == _OR and first == third:
            known[second] = old(first)
        elif opcode == 31 and word >> 1 & 0x3FF == _STWUX and second == _SP:
            known[_CHAIN] = old(first)
        elif opcode == _ADDI and second and (stack := self._stack(second)) is not None:
            known[first] = (stack + distance,)
        elif opcode == _LWZ and second:
            stack = self._stack(second)
            if stack is not None and stack + distance == _SAVED_AT:
                known[first] = old(_SAVED)
            elif second == _SP and not distance:
                known[first] = old(_CHAIN)

    def _store(self, word: int, known: dict[int, Value | None]) -> None:
        opcode, first, second = word >> 26, word >> 21 & 31, word >> 16 & 31
        width = 4 * (32 - first) if opcode == 47 else _WIDTHS[opcode]
        distance = _signed(word & 0xFFF, 12) if opcode in (60, 61) else _signed(word & 0xFFFF)
        value = self._known.get(first) if opcode in (_STW, _STWU) else None
        stack, pointer = self._stack(second) if second else None, self._stack(_SP)
        if stack is not None and -width < stack + distance - _SAVED_AT < 4:
            known[_SAVED] = value if stack + distance == _SAVED_AT else None
        if opcode & 1 and opcode != 47:  # an update
            if stack is not None:
                known[second] = (stack + distance,)
            if second == _SP:
                known[_CHAIN] = value if opcode == _STWU else None
                return
        if second == _SP:
            above = distance
        elif stack is not None and pointer is not None:
            above = stack + distance - pointer
        else:
            return
        if -width < above < 4:
            known[_CHAIN] = value if not above else None

    def _stack(self, register: int) -> int | None:
        """How far what a register holds is from the caller's stack pointer."""
        value = self._known.get(register)
        return value[0] if isinstance(value, tuple) else None


def _signed(value: int, bits: int = 16) -> int:
    return value - (1 << bits) if value >> bits - 1 else value
