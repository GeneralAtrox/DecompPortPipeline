"""What the callees of a function can see of memory, each at the moment it is called: every byte that
the function wrote for others so far, and its locals that any call of the run leads to.

Two functions lay out their frames apart, so an address on the stack has no meaning of its own. A
local is named by the order in which the calls reach it: `local0` is what the first such argument
points at. It runs up to the next local, or to the end of the frame, since nobody knows its size. So
no byte above a pointer is passed over, whichever local it belongs to. What a function saves there
for its caller is left out by whoever makes the `Stack`.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

LOCAL = "local"
Place = tuple[str, int]


@dataclass(frozen=True)
class Stack:
    """The bytes that a function wrote between `low` and `high`, by address. A pointer has `width`
    bytes in the order `order`."""

    low: int
    high: int
    written: Mapping[int, int]
    width: int
    order: Literal["little", "big"]


@dataclass(frozen=True)
class Moment:
    """One call as it is made: its numbers, what was written for others so far, and the stack."""

    arguments: tuple[int, ...]
    visible: Mapping[Place, int]
    stack: Stack


def _words(rows: Mapping[Place, int], stack: Stack) -> Iterator[tuple[list[Place], int]]:
    """Every address on the stack that the bytes hold, and where."""
    for home, at in sorted(rows):
        word = [(home, at + step) for step in range(stack.width)]
        if at % stack.width == 0 and all(place in rows for place in word):
            value = int.from_bytes(bytes(rows[place] for place in word), stack.order)
            if stack.low <= value < stack.high:
                yield word, value


def seen_by_callees(moments: Sequence[Moment]) -> list[tuple[tuple[int | str, ...], dict[Place, int | str]]]:
    """The arguments and the memory of each call, with a local's name for each address of one."""
    names: dict[int, str] = {}

    def named(value: int, stack: Stack) -> int | str:
        if not stack.low <= value < stack.high:
            return value
        return names.setdefault(value, f"{LOCAL}{len(names)}")

    def local(start: int, stack: Stack) -> dict[Place, int]:
        end = min((other for other in names if other > start), default=stack.high)
        return {(names[start], at - start): byte for at, byte in stack.written.items() if start <= at < end}

    def with_names(rows: Mapping[Place, int], stack: Stack) -> dict[Place, int | str]:
        found: dict[Place, int | str] = dict(rows)
        for word, value in _words(rows, stack):
            for place in word:
                del found[place]
            found[word[0]] = named(value, stack)
        return found

    known = -1
    while known < len(names):  # a local may lead to others, and each one more bounds the rest
        known = len(names)
        for one in moments:
            for value in one.arguments:
                named(value, one.stack)
            with_names(one.visible, one.stack)
            for start in tuple(names):
                with_names(local(start, one.stack), one.stack)
    result = []
    for one in moments:
        memory = with_names(one.visible, one.stack)
        for start in tuple(names):
            memory |= with_names(local(start, one.stack), one.stack)
        result.append((tuple(named(value, one.stack) for value in one.arguments), memory))
    return result
