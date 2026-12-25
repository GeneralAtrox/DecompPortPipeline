"""Finds floats that code only ever moves as integers.

`mov eax, [esp+4]; mov [ecx+8], eax` says nothing of a type. But if callers push a `float` there, or
the field is later passed to a function that loads that argument with `fld`, it is one.

One caller is not enough to say so. `free` and `memset` take anything, two functions with the same
code are often one, and a stale stack slot can look like an argument. So callers vote, and what is
found out this way never outweighs an address or an instruction that shows the type itself.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping

from symbols.cold_facts import Summary, is_float_like

_KIND = "w4"  # as a constant that looks like a `float`: weaker than an x87 access
_FLOAT, _OTHER, _OPEN = "float", "other", "open"
Argument = tuple[int, int]  # function, offset


def _vote(one: Summary, value: tuple | None) -> str | None:
    """What a value that a caller passes says about the argument; None if it says nothing at all."""
    if value is None or value[0] in "AEW":
        return _OPEN
    if value[0] == "X":
        return _FLOAT
    if value[0] == "K":
        return None if value[1] == 0 else _FLOAT if is_float_like(value[1]) else _OTHER
    if value[0] == "F":
        if value[1:] in one.pointers:  # x87 code on a path that is never taken says nothing then
            return _OTHER
        return _FLOAT if one.accesses.get((*value[1:], "f4")) else _OPEN
    return _OTHER  # an address


def _float_arguments(summaries: Mapping[int, Summary]) -> set[Argument]:
    votes: dict[Argument, Counter] = defaultdict(Counter)
    takers, givers = defaultdict(set), defaultdict(set)  # of an argument that is passed on
    for va, one in summaries.items():
        for target, at, value in one.passed:
            if target not in summaries or at > summaries[target].argument_bytes:
                continue  # what an earlier call left there, or one more of `...`
            votes[target, at][_vote(one, value)] += 1
            if value and value[0] == "A":
                takers[va, value[1]].add((target, at))
                givers[target, at].add((va, value[1]))
    loaded = {(va, at) for va, one in summaries.items() for at in one.float_arguments}
    found: set[Argument] = set()

    def is_float(argument: Argument) -> bool:
        cast = votes[argument]
        known = len(givers[argument] & found)
        yes, open_ones = cast[_FLOAT] + known, cast[_OPEN] - known
        if argument in loaded or not found.isdisjoint(takers[argument]):
            return cast[_OTHER] <= yes
        return yes > cast[_OTHER] + open_ones

    work = list(loaded | set(votes))
    while work:
        argument = work.pop()
        if argument not in found and is_float(argument):
            found.add(argument)
            work += takers[argument] | givers[argument]
    return found


def spread_floats(summaries: Mapping[int, Summary]) -> int:
    """Adds an access as `float` to each such field; returns how many."""
    arguments, added = _float_arguments(summaries), 0
    for va, one in summaries.items():
        fields = {(root, at) for root, at, argument in one.stored_arguments
                  if (va, argument) in arguments}  # fmt: skip
        fields |= {value[1:] for target, at, value in one.passed
                   if value and value[0] == "F" and (target, at) in arguments}  # fmt: skip
        for root, at in fields:
            if not (isinstance(root, tuple) and root[0] == "K"):
                one.accesses[root, at, _KIND] += 1
                added += 1
    return added
