"""Calling conventions, argument bytes and results of functions that have no names.

A compiler does not write a register that nobody reads. So a write to `ecx` or `edx` that only a
call can use is an argument, and one to `eax` that only the caller can use is a result.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Collection, Mapping
from dataclasses import dataclass

from symbols.cold_code import ColdCode, Mem
from symbols.cold_facts import CallSite, Seen, Summary

THISCALL, FASTCALL, STDCALL, CDECL = "__thiscall", "__fastcall", "__stdcall", "__cdecl"
_RESULTS = {"fp": "float", "eax": "uint32_t", "ax": "uint16_t", "al": "uint8_t"}  # strongest first
_FASTCALL_SHARE = 0.03  # of a program's functions, from which on /Gr was likely its default
_MIN_SITES_SHARE = 0.5
_SPILL_SHARE = 0.5  # of functions that get something in `ecx`; optimised programs have under 0.1
_FRAME = (("push", ("ebp",)), ("mov", ("ebp", "esp")))
_IUNKNOWN = (12, 4, 4)  # what QueryInterface, AddRef and Release take off the stack


@dataclass(frozen=True, slots=True)
class ColdSignature:
    va: int
    size: int
    convention: str
    stack_bytes: int  # of arguments; for `__cdecl` what callers push most often
    returns: str  # `float` also stands for `double`: both come back in st(0)
    exact_bytes: bool = True  # the function itself says how many, with `ret N`


def resolve_pops(functions: Mapping[int, ColdCode]) -> dict[int, int | None]:
    """`ret N` of each function; one that ends in a jump to another takes what that one does."""
    pops = {va: code.pops for va, code in functions.items()}
    for va, code in functions.items():
        seen, at = {va}, va
        while pops.get(at) is None and at in functions and functions[at].tails:
            at = functions[at].tails[0]
            if at in seen:
                break
            seen.add(at)
        if pops[va] is None:
            pops[va] = pops.get(at)
    return pops


def live_registers(summaries: Mapping[int, Summary]) -> dict[str, set[int]]:
    """The functions that take something in `ecx` and in `edx`, themselves or for a callee."""
    found = {}
    for register in ("ecx", "edx"):
        using = {va for va, one in summaries.items() if register in one.reads and not one.is_dump}
        callers = defaultdict(set)
        for va, summary in summaries.items():
            for target in summary.forwards.get(register, ()):
                callers[target].add(va)
        work = list(using)
        while work:
            new = callers.get(work.pop(), set()) - using
            using |= new
            work += new
        found[register] = using
    return found


def _given(calls: Collection[CallSite]) -> set[str]:
    """The registers that most callers write for a function. One that is `idle` tells nothing."""
    written = Counter(register for site in calls for register in site.fresh)
    telling = sum(not site.idle for site in calls)
    return {name for name, n in written.items() if n > _MIN_SITES_SHARE * telling}


def unsure_entries(summaries: Mapping[int, Summary]) -> set[int]:
    return {va for va, one in summaries.items() if one.may_read and "ecx" not in one.reads}


def settle_entries(
    summaries: Mapping[int, Summary], called: Collection[int] = (), pops: Mapping[int, int | None] = {},
) -> None:  # fmt: skip
    """A `push ecx` can pass an object on or make room for one, by the same code. The callers tell: they
    write `ecx` for a method, or all of them are methods and leave their own object there. An object that
    they have there tells it too, unless there is a call for which `ecx` has only what another callee left.
    `called` are virtual functions that get an object in `ecx`. A method takes its arguments off the stack,
    so what has some and leaves them there, as `pops` tells, is none."""
    sites: dict[int, list[CallSite]] = defaultdict(list)
    callers: dict[int, set[int]] = defaultdict(set)
    unsure = {va for va in unsure_entries(summaries) if not summaries[va].argument_bytes or pops.get(va) != 0}
    if not unsure:
        return
    for va, summary in summaries.items():
        for site in (*summary.calls, *summary.jumps):
            if site.target in summaries:
                sites[site.target].append(site)
                callers[site.target].add(va)
    getting = {va for va, calls in sites.items() if "ecx" in _given(calls)}.union(called)
    known = {root for one in summaries.values() for root in (*one.pointers, *((*h[:2],) for h in one.holds))}
    for va in unsure:
        held = {"object" if site.held in known else site.held for site in sites[va]}
        if "object" in held and "left" not in held:
            getting.add(va)
    quiet = {va: callers[va] - {va} for va, calls in sites.items() if all(site.idle for site in calls)}
    while True:
        for va in unsure & getting:
            summaries[va].reads.add("ecx")
        getting |= live_registers(summaries)["ecx"]
        more = {va for va, those in quiet.items() if va not in getting and those and those <= getting}
        if not more:
            return
        getting |= more  # who only passes its object on is no less a method


def _dereferenced(summaries: Mapping[int, Summary]) -> set[int]:
    """The functions that use `ecx` as an address, themselves or through a callee."""
    using = {va for va, summary in summaries.items() if "ecx" in summary.derefs}
    grown = True
    while grown:
        more = {
            va for va, s in summaries.items()
            if va not in using and not using.isdisjoint(s.forwards.get("ecx", ()))
        }  # fmt: skip
        grown = bool(more)
        using |= more
    return using


def _opening(code: ColdCode) -> list:
    """The first instructions of a function that sets up a frame."""
    insns = code.blocks[code.va].insns if code.va in code.blocks else []
    return insns if tuple((insn.name, insn.ops) for insn in insns[:2]) == _FRAME else []


def _spills(code: ColdCode) -> bool:
    return any(
        insn.name == "mov" and insn.ops[1] == "ecx" and isinstance(insn.ops[0], Mem)
        and insn.ops[0].base == "ebp" and insn.ops[0].disp < 0 for insn in _opening(code)
    )  # fmt: skip


def is_unoptimised(functions: Mapping[int, ColdCode], live: Collection[int]) -> bool:
    """Whether methods store the `ecx` they get before anything else, needed or not. Those without a frame
    count too: in a small optimised program few have one, and those can need it for that."""
    known = [va for va in live if va in functions]
    return sum(_spills(functions[va]) for va in known) > _SPILL_SHARE * max(len(known), 1)


def stack_methods(
    functions: Mapping[int, ColdCode], live: Collection[int], pops: Mapping[int, int | None],
    tables: Collection[tuple[int, ...]], summaries: Mapping[int, Summary], seen: Seen,
) -> set[int]:  # fmt: skip
    """Functions in vtables that get the object on the stack, as COM has it. Not to use `ecx` proves
    nothing by itself, as a method need not use its object, and there are classes where none does. It
    does in a program that is not optimised, where every other method stores `ecx` first, and in a
    table that opens as IUnknown's. Else the places tell that call the methods."""
    must_spill, found = is_unoptimised(functions, live), set()
    for slots in tables:
        silent = [va for va in slots if pops.get(va) and va not in live]
        is_com = tuple(pops.get(va) for va in slots[:3]) == _IUNKNOWN and silent[:3] == list(slots[:3])
        # What is not called itself is as the others, in a class where none shows anything else. To
        # leave `ecx` as it is for a callee shows nothing: that need not be on purpose.
        is_all = not seen.on_stack.isdisjoint(silent) and seen.in_register.isdisjoint(slots) and all(
            pops.get(va) and "ecx" not in summaries[va].reads for va in slots)  # fmt: skip
        found.update(va for va in (slots if is_all else silent) if va not in seen.in_register and (
            is_all or is_com or va in seen.on_stack or must_spill and _opening(functions[va])
        ))  # fmt: skip
    return found


def argument_votes(sites: Collection[CallSite], least: int) -> int:
    """Bytes that callers push for a `__cdecl` function. One `add esp` may clean up for several
    calls, so what it says counts most where the pushes agree with it."""
    votes: Counter[int] = Counter()
    for site in sites:
        pushed = 4 * site.pushed
        if site.cleaned is not None:
            votes[site.cleaned] += 3 if site.cleaned == pushed else 1
        votes[pushed] += 1
    likely = [(count, -size) for size, count in votes.items() if size >= least]
    return -max(likely)[1] if likely else least


class _Results:
    """What functions return, seen from inside and from what their callers do with it."""

    def __init__(self, summaries: Mapping[int, Summary]) -> None:
        self._summaries = summaries
        self._used: dict[int, set[str]] = defaultdict(set)
        for summary in summaries.values():
            for target, how in summary.results:
                self._used[target].add(how)

    def of(self, va: int, depth: int = 0) -> str:
        summary, used = self._summaries.get(va), self._used.get(va, set())
        inside = summary.returns if summary else set()
        for how, name in _RESULTS.items():
            if how in used or how in inside and (how != "eax" or "al" not in used):
                return name
        if summary and depth < 4 and used:
            for target in summary.returns_of:
                if (name := self.of(target, depth + 1)) != "void":
                    return name
        return "void"


def recover_signatures(
    functions: Mapping[int, ColdCode], summaries: Mapping[int, Summary],
    tables: Collection[tuple[int, ...]] = (), methods: Collection[int] = (), seen: Seen = Seen(),
) -> dict[int, ColdSignature]:  # fmt: skip
    """`tables` has the functions of each vtable. `methods` get an object in `ecx` for sure."""
    live, pops = live_registers(summaries), resolve_pops(functions)
    sites: dict[int, list[CallSite]] = defaultdict(list)
    for summary in summaries.values():
        for site in summary.calls:
            sites[site.target].append(site)
    both = live["ecx"] & live["edx"]
    is_fastcall_program = len(both) > _FASTCALL_SHARE * max(len(functions), 1)
    addressed = _dereferenced(summaries) if is_fastcall_program else set()
    slots = {va for table in tables for va in table}
    on_stack = stack_methods(functions, live["ecx"], pops, tables, summaries, seen)
    results, found = _Results(summaries), {}
    for va, code in functions.items():
        taken, calls = pops[va] or 0, sites.get(va, [])
        given = _given(calls)
        if va in on_stack:
            convention = STDCALL
        elif va in slots:
            convention = THISCALL
        elif va in both:
            convention = FASTCALL
        elif va in live["ecx"]:
            is_plain = is_fastcall_program and not taken and va not in addressed and va not in methods
            convention = FASTCALL if is_plain else THISCALL
        elif {"ecx", "edx"} <= given and is_fastcall_program:
            convention = FASTCALL
        elif "ecx" in given:
            convention = THISCALL
        else:
            least = summaries[va].argument_bytes
            # without arguments all conventions are the same code: take the program's own
            convention = STDCALL if taken else FASTCALL if (
                is_fastcall_program and not argument_votes(calls, least)) else CDECL
        exact = convention != CDECL
        least = summaries[va].argument_bytes
        size = taken if exact else argument_votes(calls, least)
        found[va] = ColdSignature(va, code.end - va, convention, size, results.of(va), exact)
    return found
