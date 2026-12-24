"""Finds floats that code only ever moves as integers.

`mov eax, [esp+4]; mov [ecx+8], eax` says nothing of a type. But if callers push a `float` there, or
the field is later passed to a function that loads that argument with `fld`, it is one.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping

from symbols.cold_facts import Summary

_KIND = "f4"


def spread_floats(summaries: Mapping[int, Summary]) -> int:
    """Adds an access as `float` to each such field; returns how many."""
    arguments = {(va, at) for va, one in summaries.items() for at in one.float_arguments}
    handed = defaultdict(set)  # an argument: the callers' own that are passed on as it, and back
    for va, one in summaries.items():
        for target, at, value in one.passed:
            if target not in summaries or at > summaries[target].argument_bytes:
                continue  # what an earlier call left there, or one more of `...`
            if value[0] == "X":
                arguments.add((target, at))
            elif value[0] == "A":
                handed[target, at].add((va, value[1]))
                handed[va, value[1]].add((target, at))
    work = list(arguments)
    while work:
        new = handed.get(work.pop(), set()) - arguments
        arguments |= new
        work += new
    added = 0
    for va, one in summaries.items():
        fields = {(root, at) for root, at, argument in one.stored_arguments
                  if (va, argument) in arguments}  # fmt: skip
        fields |= {value[1:] for target, at, value in one.passed
                   if value[0] == "F" and (target, at) in arguments}  # fmt: skip
        for root, at in fields:
            if not (isinstance(root, tuple) and root[0] == "K"):
                one.accesses[root, at, _KIND] += 1
                added += 1
    return added
