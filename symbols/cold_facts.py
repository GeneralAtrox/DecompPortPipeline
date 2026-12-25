"""The facts that `cold_flow` gathers of one x86-32 function, and what it knows of x87 code.

Every fact is read along a real path from the function's start, so a register that holds `this` on
one path only is still followed there. Values are small tuples:

    ("P", root, offset)  a pointer into an object; root "T" is what `ecx` held on entry, "D" what
                         `edx` held, ("N", site) what the call at `site` returned
    ("F", root, offset)  the dword that was read from there; root ("K", address) is a global
    ("S", offset)        an address in the frame, from where the return address lies
    ("A", offset)        the argument that lies there
    ("K", number)        a constant        ("E", register)  a register the caller owns
    ("X",)               a `float` that was put where an argument goes
    ("L",)               what a callee left in `ecx`, that is of no use to anybody
    ("W", value, offset) the dword that was read from where another value points to
    ("B", argument, offset)  that far behind where an argument points to
    ("C", callee)        what that function returned, no object of an allocation that is seen
    ("R", value, is_beside, va)  what the `push ecx` at `va` stored, that can be there for the room alone;
                         `is_beside` says that an object of unknown size is made right below it
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field

from symbols.cold_code import ColdCode, Mem

SAVED = frozenset({"ebx", "esi", "edi", "ebp"})
# x87: (values needed on the stack, change of its depth)
X87 = dict.fromkeys("fld fild fldz fld1 fldpi fldl2e fldl2t fldln2 fldlg2 fbld".split(), (0, 1))
X87 |= dict.fromkeys("fstp fistp fcomp ficomp fucomp fcomip fucomip fbstp".split(), (1, -1))
X87 |= dict.fromkeys("faddp fsubp fsubrp fmulp fdivp fdivrp fpatan fyl2x fyl2xp1".split(), (2, -1))
X87 |= dict.fromkeys("fcompp fucompp fcompi fucompi".split(), (2, -2))
X87 |= {"fsincos": (1, 1), "fptan": (1, 1), "fxch": (2, 0), "fscale": (2, 0)}
X87 |= dict.fromkeys(
    ("fnstsw fnstcw fldcw fnclex fninit wait fwait ffree fnop fldenv fnstenv fnsave frstor "
     "fstsw fstcw fclex finit fstenv fsave").split(),
    (0, 0),
)
_MAX_BASES = 4  # one below the other
LEFT = ("L",)
FP_RESERVE = 8  # depth to start with in a function that takes arguments on the x87 stack


def is_float_like(bits: int) -> bool:
    """Whether a constant is far likelier a `float` than an integer: 0.0001 to 1e7, round-ish."""
    size = bits & 0x7FFFFFFF
    return 0x38D1B717 <= size <= 0x4B18967F and (bits & 0xFF == 0 or size % 0x10000 == 0xCCCD
                                                 or bits & 0xFFFF in (0x999A, 0x3333, 0x6666))


@dataclass
class CallSite:
    """How one place calls `target`. `fresh` are the registers written for this call only, `idle`
    says that `ecx` still has what the caller got in it, by chance or not. `has_x87` says that a
    value is on the x87 stack, where only functions such as `_ftol` expect one. `held` tells of an `ecx`
    that was not written for this call alone: "object" that it has one, not used before, "left" that it is of
    no use. A tuple is the value that it has, "checked" one that nothing is known of but that it is not NULL.
    `waiting` are the calls before, by their index, that left arguments which nobody has cleaned up yet, `rest`
    the bytes of these. `left` are the places of its own that a clean-up behind a later call took off. It is None
    if that proves nothing: a clean-up before did not take them all, though a caller does that for all its calls
    at once, or a callee in between is not known and was guessed to take something."""

    va: int
    target: int
    fresh: frozenset[str]
    pushed: int
    cleaned: int | None
    idle: bool = False
    has_x87: bool = False
    held: str | tuple = ""
    waiting: tuple[int, ...] = ()
    rest: int = 0
    left: set[int] | None = field(default_factory=set)


@dataclass
class Summary:
    """The facts of one function. `events` keeps the order that they happen in."""

    va: int
    accesses: Counter = field(default_factory=Counter)  # (root, offset, kind)
    indexed: set = field(default_factory=set)  # (root, offset) of what a register indexes
    pointers: set = field(default_factory=set)  # (root, offset) whose value is an address
    receivers: set = field(default_factory=set)  # (root, offset, target): passed on in `ecx`
    holds: set = field(default_factory=set)  # (root, offset, site): keeps what a call returned
    events: dict = field(default_factory=dict)  # ("call" | "store", root, offset, value)
    allocations: dict[int, tuple[int, int]] = field(default_factory=dict)  # site: (size, callee)
    reads: set[str] = field(default_factory=set)  # registers whose value on entry is used
    may_read: bool = False  # `ecx` too, or it was pushed for the room: `cold_held.settle_entries`
    derefs: set[str] = field(default_factory=set)  # those that are used as an address
    forwards: dict = field(default_factory=lambda: defaultdict(set))  # register: callees
    argument_bytes: int = 0
    returns: set[str] = field(default_factory=set)  # "eax", "ax", "al", "fp", "junk"
    gives_back: set = field(default_factory=set)  # values that it returns, objects or what points to one
    locals: set = field(default_factory=set)  # (offset, constructor or vtable) of objects in the frame
    frame_tables: set = field(default_factory=set)  # the same for vtables alone, which code stores there itself
    keeps: set = field(default_factory=set)  # (global, callee): puts what that one returned there
    returns_of: set[int] = field(default_factory=set)  # callees whose result it returns
    calls: list[CallSite] = field(default_factory=list)
    jumps: list[CallSite] = field(default_factory=list)  # to another function, that returns for this one
    nested: set[int] = field(default_factory=set)  # callees that left what lay on top to an outer call
    results: set = field(default_factory=set)  # (callee, "eax" | "al" | "fp") as they are used
    fp_change: int = 0
    returns_this: bool = False
    is_dump: bool = False  # puts registers of its caller into globals, as a crash report does
    float_arguments: set[int] = field(default_factory=set)  # offsets that x87 code reads
    stored_arguments: set = field(default_factory=set)  # (root, offset, argument)
    passed: set = field(default_factory=set)  # (callee, its argument, value)
    virtual_calls: set = field(default_factory=set)  # (object, offset of the slot, "ecx" | "stack")
    points: set = field(default_factory=set)  # (global, address of static data that is put there)
    gives: set = field(default_factory=set)  # (argument, site): puts what a call returned where it says
    fills: set = field(default_factory=set)  # (argument, end): writes up to there where it points to
    builds: set = field(default_factory=set)  # (argument, callee): passes it on in `ecx`
    addressed: set[int] = field(default_factory=set)  # arguments that it reads or writes through


@dataclass(frozen=True)
class Seen:
    """Virtual functions that are seen to be called with their object in `ecx`, or on the stack."""

    in_register: frozenset[int] = frozenset()
    on_stack: frozenset[int] = frozenset()


class State:
    __slots__ = ("regs", "sp", "stack", "fresh", "eax", "fp", "fp_call", "pushes", "open", "spent",
                 "is_followed", "is_checked", "same")  # fmt: skip

    def __init__(self) -> None:
        self.regs = {"ecx": ("P", "T", 0), "edx": ("P", "D", 0)}
        self.regs |= {name: ("E", name) for name in SAVED}
        self.sp: int | None = 0
        self.stack: dict[int, tuple | None] = {}
        self.fresh: set[str] = set()
        self.is_followed = False  # `ecx` was used since it got its value, for more than a check for NULL
        self.is_checked = False  # for that, since then
        self.same: dict[tuple, tuple] = {}  # what was stored to a global or field, by what a load of it gives
        self.eax: tuple = ("none",)
        self.fp, self.fp_call = 0, None
        self.pushes: list[int] = []  # where arguments of a coming call lie
        # Those before a call that may have taken none, and those of calls that did, not cleaned up yet:
        # (place, how many lay below it, index of the call in `Summary.calls`)
        self.open: list[tuple[int, int, int]] = []
        self.spent: list[tuple[int, int, int]] = []

    def copy(self) -> State:
        other = State.__new__(State)
        other.regs, other.stack = dict(self.regs), dict(self.stack)
        other.fresh, other.pushes = set(self.fresh), list(self.pushes)
        other.open, other.spent = list(self.open), list(self.spent)
        other.same = dict(self.same)
        other.sp, other.eax, other.fp, other.fp_call = self.sp, self.eax, self.fp, self.fp_call
        other.is_followed, other.is_checked = self.is_followed, self.is_checked
        return other

    def key(self) -> frozenset:
        found = {(name, v[1]) for name, v in self.regs.items() if v and v[0] == "P"}
        return frozenset(found | {(at, v[1]) for at, v in self.stack.items() if v and v[0] in "PR"})


def plain(value: tuple | None) -> tuple | None:
    """A value without the doubt whether it was pushed for the room alone."""
    return value[1] if value and value[0] == "R" else value


def takes_x87_arguments(code: ColdCode) -> bool:
    """Whether the first x87 instruction uses a value that the function did not load, as `__ftol`
    does with what it is to round."""
    for insn in code.blocks[code.va].insns if code.va in code.blocks else ():
        if insn.name == "call":
            return False
        if insn.name[0] == "f" and X87.get(insn.name, (1, 0)) != (0, 0):
            return X87.get(insn.name, (1, 0))[0] > 0
    return False


def x87_imports(functions: Mapping[int, ColdCode], summaries: Mapping[int, Summary]) -> set[int]:
    """Jumps to a DLL's `_ftol`: what they are called with is on the x87 stack, never pushed, and
    callers use `eax` after them."""
    jumps = {va for va, code in functions.items() if not code.tails and all(
        insn.name == "jmp" for block in code.blocks.values() for insn in block.insns)}  # fmt: skip
    votes: Counter[int] = Counter()
    for summary in summaries.values():
        for site in summary.calls:
            if site.target in jumps:
                votes[site.target] += 1 if site.has_x87 and not site.pushed else -1
    whole = {target for summary in summaries.values() for target, how in summary.results if how == "eax"}
    return {va for va, count in votes.items() if count > 0 and va in whole}


def object_bytes(summaries: Mapping[int, Summary]) -> dict[int, int]:
    """How much of the object in `ecx` each function is seen to use, itself or through those that it
    passes the object on to, as a constructor does for a base or a member. It can be larger."""
    found, calls = {}, []
    for va, summary in summaries.items():
        ends = [at + int(kind[1:]) if kind[1:].isdigit() else at + 1  # `lea`: something is there
                for root, at, kind in summary.accesses if root == "T"]  # fmt: skip
        for what, root, at, value in summary.events:
            if root == "T":
                ends.append(at + 4 if what == "store" else at)
                calls += [(va, at, value)] if what == "call" else []
        found[va] = max(ends, default=0) + 3 & ~3
    for _ in range(_MAX_BASES):
        for va, at, target in calls:
            found[va] = max(found[va], at + found.get(target, 0) if found.get(target) else 0)
    return found


def result_bytes(summaries: Mapping[int, Summary], objects: Mapping[int, int]) -> dict[int, int]:
    """The same for what each function writes to where its first argument points, itself, with a
    constructor or through another callee, as one does that returns an object."""
    found, calls = {}, []
    for va, one in summaries.items():
        ends = [end for at, end in one.fills if at == 4]
        ends += [objects.get(callee, 0) for at, callee in one.builds if at == 4]
        found[va] = max(ends, default=0) + 3 & ~3
        calls += [(va, callee) for callee, at, value in one.passed if at == 4 and value == ("A", 4)]
    for _ in range(_MAX_BASES):
        for va, callee in calls:
            found[va] = max(found[va], found.get(callee, 0))
    return found


def frame_helpers(functions: Mapping[int, ColdCode]) -> dict[int, str]:
    """`__chkstk` and `__EH_prolog` of the C library, which change the caller's frame and leave its
    `ecx` alone. They are told by how they do it: one moves `esp` down by `eax`, the other sets
    `ebp`."""
    found = {}
    for va, code in functions.items():
        insns = [insn for block in code.blocks.values() for insn in block.insns]
        if len(insns) > 32 or code.pops is None:
            continue
        if any(i.name == "lea" and i.ops == ("ebp", Mem(0, "esp", None, 1, 12)) for i in insns):
            found[va] = "prolog"
        elif any(i.name == "mov" and i.ops in (("esp", "ecx"), ("esp", "eax")) or
                 i.name == "xchg" and set(i.ops) == {"eax", "esp"} for i in insns) and any(
            i.name == "test" and isinstance(i.ops[0], Mem) for i in insns
        ):  # fmt: skip
            found[va] = "probe"
    return found
