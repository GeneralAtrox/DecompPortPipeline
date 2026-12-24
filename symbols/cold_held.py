"""What `ecx` has at a call where it was not written for that call alone, and which functions that makes
methods.

`if (one) one->Run()` asks for NULL in `ecx`, and leaves the object there. `if (count) Free()` is the same
code. Only what the value is tells them apart: `new` made it, a caller passed an object, or another place
uses it as one.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Collection, Mapping

from symbols.cold_facts import CallSite, Summary
from symbols.cold_sigs import given_registers, live_registers

_MAX_STEPS = 6  # from an argument to what a caller passes, or from a result to what a callee returns


class Held:
    """Knows which values point to an object, from all that is done with them anywhere."""

    def __init__(self, summaries: Mapping[int, Summary]) -> None:
        self._summaries = summaries
        self._cells: set[tuple] = set()  # globals that point to one, as `Summary.pointers` has them
        self._sources: dict[tuple, set[tuple]] = defaultdict(set)  # global or argument: (function, value)
        for va, one in summaries.items():
            self._cells |= {cell for cell in one.pointers if isinstance(cell[0], tuple)}
            self._cells |= {hold[:2] for hold in one.holds}
            for cell, callee in one.keeps:
                self._sources[cell, 0].add((va, ("C", callee)))
            for target, at, value in one.passed:
                if value:
                    self._sources[target, at].add((va, value))

    def is_object(self, va: int, value: tuple | None, steps: int = 0) -> bool:
        """Whether a value in the function at `va` points to an object, as far as that is seen."""
        if value is None or steps > _MAX_STEPS:
            return False
        kind, *rest = value
        if kind in "PS":
            return True
        one = self._summaries.get(va)
        if one is None:
            return False
        if kind == "K":
            return ("call", value, 0) in {event[:3] for event in one.events}
        if kind == "C":
            made = self._summaries[rest[0]].gives_back if rest[0] in self._summaries else ()
            return any(self.is_object(rest[0], result, steps + 1) for result in made)
        if kind == "F" and (tuple(rest) in one.pointers or tuple(rest) in self._cells):
            return True
        if kind == "A" and rest[0] in one.addressed:
            return True
        key = tuple(rest) if kind == "F" else (va, *rest) if kind == "A" else None
        return any(self.is_object(caller, source, steps + 1) for caller, source in self._sources.get(key, ()))


def unsure_entries(summaries: Mapping[int, Summary]) -> set[int]:
    return {va for va, one in summaries.items() if one.may_read and "ecx" not in one.reads}


def checked_callees(summaries: Mapping[int, Summary]) -> set[int]:
    """Functions that are called with something in `ecx` that nothing in their caller tells more of."""
    return {site.target for one in summaries.values() for site in (*one.calls, *one.jumps)
            if isinstance(site.held, tuple) and "ecx" not in site.fresh}  # fmt: skip


def settle_entries(
    summaries: Mapping[int, Summary], called: Collection[int] = (), pops: Mapping[int, int | None] = {},
    points: Callable[[int, tuple], bool] = lambda va, value: False,
) -> None:  # fmt: skip
    """A `push ecx` can pass an object on or make room for one, by the same code. The callers tell: they
    write `ecx` for a method, or all of them are methods and leave their own object there. An object that
    they have there tells it too, unless there is a call for which `ecx` has only what another callee left.
    `called` are virtual functions that get an object in `ecx`. A method takes its arguments off the stack,
    so what has some and leaves them there, as `pops` tells, is none. `points` tells what is an object, once
    the classes are known. A function that does not use `ecx` but takes arguments off is a method if that is
    how all others have it: with none a free function is as likely."""
    sites: dict[int, list[tuple[int, CallSite]]] = defaultdict(list)
    for va, summary in summaries.items():
        for site in (*summary.calls, *summary.jumps):
            if site.target in summaries:
                sites[site.target].append((va, site))
    unsure = {va for va in unsure_entries(summaries) if not summaries[va].argument_bytes or pops.get(va) != 0}
    held, objects = Held(summaries), set()
    for target, calls in sites.items():
        found = {_kind(held, points, va, site) for va, site in calls if not site.idle}
        if "object" in found and "left" not in found and target in unsure:
            objects.add(target)
        elif "object" in found and pops.get(target) and found <= {"object", "checked", "fresh"}:
            for _, site in calls:
                if not site.idle:
                    site.fresh |= {"ecx"}
    if not unsure:
        return
    getting = {va for va, calls in sites.items() if "ecx" in given_registers([site for _, site in calls])}
    getting |= objects.union(called)
    quiet = {va: {caller for caller, _ in calls} - {va} for va, calls in sites.items()
             if all(site.idle for _, site in calls)}  # fmt: skip
    while True:
        for va in unsure & getting:
            summaries[va].reads.add("ecx")
        getting |= live_registers(summaries)["ecx"]
        more = {va for va, those in quiet.items() if va not in getting and those and those <= getting}
        if not more:
            return
        getting |= more  # who only passes its object on is no less a method


def _kind(held: Held, points: Callable[[int, tuple], bool], va: int, site: CallSite) -> str:
    if isinstance(site.held, str) and site.held:
        return site.held
    if site.held and (held.is_object(va, site.held) or points(va, site.held)):
        return "object"
    return "fresh" if "ecx" in site.fresh else "checked" if site.held else ""
