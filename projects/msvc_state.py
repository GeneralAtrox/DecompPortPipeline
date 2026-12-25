"""What the places of a function hold at one instruction: its registers, its part of the stack and memory.

A place on the stack keeps what it holds only as long as nobody else can write to it. Once the address of
one was taken, any write by an address that is not known and any function that is called may change them
all: the code does not tell how far the variable at that address reaches. Only what was put there for a
variable that has no address, as `msvc_locals` tells, stays.
"""
from __future__ import annotations

from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_FS

from projects.msvc_jumps import Test
from projects.msvc_looks import Ends, Look, nearer
from projects.msvc_values import Range, Ranges, Symbol, Terms, Value

REGISTERS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
WHOLE = {part: f"e{name}x" for name in "abcd" for part in (f"{name}l", f"{name}h", f"{name}x")} | {
    name[1:]: name for name in REGISTERS[4:]
}  # fmt: skip
Place = str | int | Value
_STACK: Symbol = ("in", 0, "esp")
_UNSURE = "?"  # whose a place was, where ways meet that do not agree
_MOST_LOST = 8  # values that a place may have held
ENDLESS = 1 << 31  # bytes, where nobody knows how many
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
    are the places on it that are now a variable's which has no address. `seen` are the places on the stack of which
    anything was known on some way, held or not, each with the variable that has an address and is there, if any.
    `shared` are the variables whose address was taken on some way: who has it may write to them. `lost` is what places
    held that they may have written to since then, by what each way tells. `bits` are the unknowns that are only some bits
    of another one: (that one, which). `far` are the ends in the `ranges` that only some bits tell and that are further
    away than any program is long: no index is judged by them. `loose` is the most of each unknown that is only told by
    how few bits something has that is the same: see `near`."""

    held: dict[Place, Value]
    ranges: dict[Terms, Range] = field(default_factory=dict)
    pushed: frozenset[int] = frozenset()
    tested: Test | None = None
    is_taken: bool = False
    private: frozenset[int] = frozenset()
    seen: dict[Place, str] = field(default_factory=dict)
    shared: frozenset[str] = frozenset()
    lost: dict[Place, frozenset[Value]] = field(default_factory=dict)
    bits: dict[Symbol, tuple[Symbol, Look]] = field(default_factory=dict)
    far: dict[Terms, Ends] = field(default_factory=dict)
    loose: dict[Terms, int] = field(default_factory=dict)

    def near(self) -> Ranges:
        """The ranges as an index is judged by them: without the ends that are too `far` away, and without a `loose`
        most. That an index is the same as some 4 bits does not tell that it gets to 15. All that is made of it, or
        added to it, still has the ends that these bits have."""
        loose = {key: (self.far.get(key, (None, None))[0], most) for key, most in self.loose.items()}
        return nearer(self.ranges, {**self.far, **loose})

    def copy(self, ranges: dict[Terms, Range] | None = None) -> State:
        ranges = dict(self.ranges) if ranges is None else ranges
        return State(
            dict(self.held), ranges, self.pushed, self.tested, self.is_taken, self.private, dict(self.seen), self.shared,
            dict(self.lost), dict(self.bits), dict(self.far), dict(self.loose),
        )  # fmt: skip

    def forget(self, symbol: Symbol) -> None:
        """The low bytes of what is forgotten are as well."""
        for key in [key for key in self.ranges if any(symbol in (one, *_inner(one)) for one, _ in key)]:
            del self.ranges[key]
            self.far.pop(key, None)
            self.loose.pop(key, None)
        for key in [key for key, (root, _) in self.bits.items() if symbol in (key, root, *_inner(root))]:
            del self.bits[key]

    def put(self, place: Place, value: Value, *, is_private: bool = False, name: str = "") -> None:
        self.held[place] = value
        self.lost.pop(place, None)
        if isinstance(place, int) or isinstance(place, Value) and is_frame(place):
            self.seen[place] = name
        if isinstance(place, int):
            self.private = self.private | {place} if is_private else self.private - {place}
            self.pushed -= {place}

    def is_lost(self, place: Place, name: str) -> bool:
        """Whether a place on the stack that is not held was known to hold something, which nobody has changed as far as
        the code tells. Not if another variable is there now that was written by its address."""
        was = self.seen.get(place)
        return was is not None and (was in (name, _UNSURE) or name not in self.shared)

    def change(self, names: Collection[str]) -> None:
        """Whatever these variables were known to hold, they may well hold something else now, or still the same."""
        self.lost |= {
            place: frozenset({self.held[place]}) for place, name in self.seen.items()
            if name in names and place in self.held and place not in self.private
        }  # fmt: skip

    def drop(self, *, stack: bool, memory: bool = True, names: Collection[str] | None = None) -> None:
        """Forgets all that is held in memory, on the stack or elsewhere, and that others may write to. On the stack only
        those variables are really written to that these are the `names` of, or whose address was taken: what others hold
        is kept, if it is known whose it is."""
        written = self.shared if names is None else self.shared | {*names}
        kept = self.private | {place for place, name in self.seen.items() if name not in ("", _UNSURE, *written)}
        if stack:
            self.change(written)
        for place in list(self.held):
            if stack and isinstance(place, int) and place not in kept or memory and isinstance(place, Value):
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
        it may be there for a function that is called. What the function was given itself is not, as it is above that."""
        known = self.pushed | self.private
        return [each for each in self.held if isinstance(each, int) and each < 0 and each not in known]

    def settle(self, *, is_framed: bool) -> None:
        """Forgets what is behind the end of the stack, or all of it once nobody knows where that is, unless the
        frame's register still tells where its places are."""
        end = self.held["esp"]
        if is_stack(end):
            self.drop_below(end.const)
            for known in (self.seen, self.lost):
                for place in [each for each in known if isinstance(each, int) and each < end.const]:
                    del known[place]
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
        is_open = size < ENDLESS  # else it only ends where its variable does
        return [
            each for each in places
            if start.const - 4 < each < start.const + size and (is_open or each not in self.private)
        ]  # fmt: skip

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

    def overwrite(self, start: Value | None, size: int, *, is_frames: bool, is_told: bool, name: str = "") -> None:
        """Forgets what a write of so many bytes may change. `is_frames`: the address was made from the
        stack's. `is_told`: what the place then holds is told by who asks for this. `name` is the variable that is
        written to, if it is one on the stack that has an address and the instruction itself names it."""
        if start is None or not is_stack(start):
            self.drop(stack=self.is_taken or is_frames, names={name} if name else None)
            return
        if size >= ENDLESS:
            self.change(self.shared)
        else:  # what is written over as a whole is new, and what is left of the others was known
            first, end = start.const, start.const + size
            self.seen = {
                each: own for each, own in self.seen.items() if not isinstance(each, int) or not first <= each <= end - 4
            }
            for place in [each for each in self.lost if isinstance(each, int) and first - 4 < each < end]:
                del self.lost[place]
            self.seen |= {each - each % 4: name for each in (first, end - 1) if not first <= each - each % 4 <= end - 4}
        reached = self.reached(start, size, is_frames=is_frames)
        for place in list(self.held):
            if isinstance(place, int):
                is_other = is_told and size == 4 and place == start.const or place not in reached
            else:  # the same place by an address that nobody knows to be on the stack
                is_other = isinstance(place, str) or bool(place.base) or not (self.is_taken or is_frame(place))
            if not is_other:
                del self.held[place]


def loose_on(states: Sequence[State], ranges: Ranges) -> dict[Terms, int]:
    """The `loose` ones of what is known where some ways meet: those that no way tells in another manner."""
    found: dict[Terms, int] = {}
    for key in {key for one in states for key in one.loose} & ranges.keys():
        most = ranges[key].most
        same = [one for one in states if most is not None and one.ranges.get(key, Range()).most == most]
        if same and all(one.loose.get(key) == most for one in same):
            found[key] = most
    return found


def seen_on(states: Sequence[State]) -> dict[Place, str]:
    """What was known of the stack on any of some ways."""
    found: dict[Place, str] = {}
    for one in states:
        for place, name in one.seen.items():
            found[place] = name if found.get(place, name) == name else _UNSURE
    return found


def lost_on(states: Sequence[State], held: Mapping[Place, Value]) -> dict[Place, frozenset[Value]]:
    """What places held that others may have written to on some of these ways, where that is told on each of them on
    which anything was known there."""
    found: dict[Place, frozenset[Value]] = {}
    for place in {place for one in states for place in one.lost} - held.keys():
        ways = [one.lost.get(place) or {*filter(None, [one.held.get(place)])} for one in states if place in one.seen]
        if all(ways) and len(every := frozenset().union(*ways)) <= _MOST_LOST:
            found[place] = every
    return found


def _inner(symbol: Symbol) -> Iterator[Symbol]:
    """What an unknown is the low bytes of, if it is that."""
    if isinstance(symbol[2], tuple) and isinstance(symbol[2][1], tuple):
        yield symbol[2][1]
        yield from _inner(symbol[2][1])


def _is_thread(op: capstone.x86.X86Op) -> bool:
    """Whether an operand is in the thread's own block, where the handlers of exceptions are chained."""
    return op.mem.segment == X86_REG_FS


def writes(one: capstone.CsInsn) -> Iterator[tuple[int, capstone.x86.X86Op]]:
    """(number, operand) of each in memory that an instruction writes, but no whole rows of them."""
    for number, op in enumerate(one.operands):
        if op.type == X86_OP_MEM and not _is_thread(op):
            if op.access & capstone.CS_AC_WRITE or one.mnemonic.startswith(_FLOAT_STORES):
                yield number, op
