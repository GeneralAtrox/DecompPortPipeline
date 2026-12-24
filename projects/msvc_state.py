"""What the places of a function hold at one instruction: its registers, its part of the stack and memory.

A place on the stack keeps what it holds only as long as nobody else can write to it. Once the address of
one was taken, any write by an address that is not known and any function that is called may change them
all: the code does not tell how far the variable at that address reaches. Only what was put there for a
variable that has no address, as `msvc_locals` tells, stays.
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_FS

from projects.msvc_jumps import Test
from projects.msvc_values import Range, Symbol, Terms, Value

REGISTERS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
WHOLE = {part: f"e{name}x" for name in "abcd" for part in (f"{name}l", f"{name}h", f"{name}x")} | {
    name[1:]: name for name in REGISTERS[4:]
}  # fmt: skip
Place = str | int | Value
_STACK: Symbol = ("in", 0, "esp")
_FLOAT_STORES = ("fst", "fist", "fbst", "fnst", "fnsave", "fsave")


def whole(name: str) -> str:
    """The 32-bit register that a register is part of."""
    return WHOLE.get(name, name)


def is_stack(value: Value) -> bool:
    """Whether a value is an address at a known distance from where the stack was at first."""
    return not value.base and value.terms == ((_STACK, 1),)


def is_frame(value: Value) -> bool:
    """Whether a value was made from the stack's address, known or not."""
    return any(symbol[2] == "esp" for symbol, _ in value.terms)


@dataclass
class State:
    """`held` is what each place holds: a register, a distance from where the stack was, or an address.
    `ranges` is known of the unknowns. `pushed` are the places on the stack that still hold what was put there
    for a function that is called. `tested` is the comparison that the flags are still of. `is_taken`
    says whether anything but the registers of the stack may hold the address of a place on it, and `private`
    are the places on it that are now a variable's which has no address."""

    held: dict[Place, Value]
    ranges: dict[Terms, Range] = field(default_factory=dict)
    pushed: frozenset[int] = frozenset()
    tested: Test | None = None
    is_taken: bool = False
    private: frozenset[int] = frozenset()

    def copy(self, ranges: dict[Terms, Range] | None = None) -> State:
        ranges = dict(self.ranges) if ranges is None else ranges
        return State(dict(self.held), ranges, self.pushed, self.tested, self.is_taken, self.private)

    def forget(self, symbol: Symbol) -> None:
        for key in [key for key in self.ranges if any(one == symbol for one, _ in key)]:
            del self.ranges[key]

    def put(self, place: Place, value: Value, *, is_private: bool = False) -> None:
        self.held[place] = value
        if isinstance(place, int):
            self.private = self.private | {place} if is_private else self.private - {place}
            self.pushed -= {place}

    def drop(self, *, stack: bool, memory: bool = True) -> None:
        """Forgets all that is held in memory, on the stack or elsewhere, and that others may write to."""
        for place in list(self.held):
            if stack and isinstance(place, int) and place not in self.private or memory and isinstance(place, Value):
                del self.held[place]

    def drop_below(self, end: int) -> None:
        for place in [each for each in self.held if isinstance(each, int) and each < end]:
            del self.held[place]

    def bytes_pushed(self) -> int:
        """How many bytes for functions are at the end of the stack."""
        first = end = self.held["esp"].const
        while end in self.pushed:
            end += 4
        return end - first

    def moved(self) -> list[int]:
        """The places on the stack that hold what was not pushed and is no variable's as far as that is known:
        it may be there for a function that is called."""
        known = self.pushed | self.private
        return [each for each in self.held if isinstance(each, int) and each not in known]

    def settle(self, *, is_framed: bool) -> None:
        """Forgets what is behind the end of the stack, or all of it once nobody knows where that is, unless the
        frame's register still tells where its places are."""
        end = self.held["esp"]
        if is_stack(end):
            self.drop_below(end.const)
            self.pushed = frozenset(each for each in self.pushed if each >= end.const)
        else:
            self.pushed = frozenset()
            if not is_framed:
                self.drop_below(1 << 31)

    def reached(self, start: Value | None, size: int, *, is_frames: bool) -> list[int]:
        """The places on the stack that so many bytes at an address may be of. `is_frames`: the address was made
        from the stack's."""
        places = [each for each in self.held if isinstance(each, int)]
        if start is None or not is_stack(start):
            return [each for each in places if (self.is_taken or is_frames) and each not in self.private]
        return [each for each in places if start.const - 4 < each < start.const + size]

    def take(self, one: capstone.CsInsn) -> None:
        """Notes whether an instruction puts an address on the stack where anybody may use it."""
        ops = one.operands
        if self.is_taken or not ops:
            return
        first = one.reg_name(ops[0].reg) if ops[0].type == X86_OP_REG else ""
        if first == "esp" and one.mnemonic != "push" or ops[0].type == X86_OP_MEM and _is_thread(ops[0]):
            return
        used = {one.reg_name(op.reg) for op in ops if op.type == X86_OP_REG and op.access & capstone.CS_AC_READ}
        if one.mnemonic == "lea":
            used = {one.reg_name(each) for each in (ops[1].mem.base, ops[1].mem.index) if each}
        elif one.mnemonic == "mov" and first == "ebp":
            used -= {"esp"}  # the frame of a function
        self.is_taken = "esp" in used or "ebp" in used and is_frame(self.held["ebp"])

    def overwrite(self, start: Value | None, size: int, *, is_frames: bool, is_told: bool) -> None:
        """Forgets what a write of so many bytes may change. `is_frames`: the address was made from the
        stack's. `is_told`: what the place then holds is told by who asks for this."""
        if start is None or not is_stack(start):
            self.drop(stack=self.is_taken or is_frames)
            return
        reached = self.reached(start, size, is_frames=is_frames)
        for place in list(self.held):
            if isinstance(place, int):
                is_other = is_told and size == 4 and place == start.const or place not in reached
            else:  # the same place by an address that nobody knows to be on the stack
                is_other = isinstance(place, str) or bool(place.base) or not (self.is_taken or is_frame(place))
            if not is_other:
                del self.held[place]


def _is_thread(op: capstone.x86.X86Op) -> bool:
    """Whether an operand is in the thread's own block, where the handlers of exceptions are chained."""
    return op.mem.segment == X86_REG_FS


def writes(one: capstone.CsInsn) -> Iterator[tuple[int, capstone.x86.X86Op]]:
    """(number, operand) of each in memory that an instruction writes, but no whole rows of them."""
    for number, op in enumerate(one.operands):
        if op.type == X86_OP_MEM and not _is_thread(op):
            if op.access & capstone.CS_AC_WRITE or one.mnemonic.startswith(_FLOAT_STORES):
                yield number, op
