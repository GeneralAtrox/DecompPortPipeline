"""Calling conventions, argument bytes and results of functions that have no names.

A compiler does not write a register that nobody reads. So a write to `ecx` or `edx` that only a
call can use is an argument, and one to `eax` that only the caller can use is a result.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Collection, Mapping
from dataclasses import dataclass

from symbols.cold_code import ColdCode
from symbols.cold_facts import CallSite, Summary

THISCALL, FASTCALL, STDCALL, CDECL = "__thiscall", "__fastcall", "__stdcall", "__cdecl"
_RESULTS = {"fp": "float", "eax": "uint32_t", "ax": "uint16_t", "al": "uint8_t"}  # strongest first
_FASTCALL_SHARE = 0.03  # of a program's functions, from which on /Gr was likely its default
_MIN_SITES_SHARE = 0.5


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
        using = {va for va, summary in summaries.items() if register in summary.reads}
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
    slots: Collection[int] = (), methods: Collection[int] = (),
) -> dict[int, ColdSignature]:  # fmt: skip
    """`slots` are functions in vtables, `methods` those that get an object in `ecx` for sure."""
    live, pops = live_registers(summaries), resolve_pops(functions)
    sites: dict[int, list[CallSite]] = defaultdict(list)
    for summary in summaries.values():
        for site in summary.calls:
            sites[site.target].append(site)
    both = live["ecx"] & live["edx"]
    is_fastcall_program = len(both) > _FASTCALL_SHARE * max(len(functions), 1)
    addressed = _dereferenced(summaries) if is_fastcall_program else set()
    results, found = _Results(summaries), {}
    for va, code in functions.items():
        taken, calls = pops[va] or 0, sites.get(va, [])
        written = Counter(register for site in calls for register in site.fresh)
        telling = sum(not site.idle for site in calls)
        given = {name for name, n in written.items() if n > _MIN_SITES_SHARE * telling}
        if va in slots:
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
