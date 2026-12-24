"""What a value is at its least or its most on one way, and what tells that: see `msvc_spans`."""
from __future__ import annotations

from collections.abc import Collection, Iterator
from dataclasses import dataclass, replace

from projects.msvc_looks import Fact
from projects.msvc_values import COUNT, Ranges, Symbol, Terms, Value, folded

LEAST, MOST = 0, 1
NOTHING, ROUNDS, TOLD = 0, 1, 2  # what tells some of a value: how often loops went round, anything else, or both


class EndlessError(Exception):
    """Nothing stops a loop from moving the value on, or nobody knows what it was."""


@dataclass(frozen=True, slots=True)
class End:
    """What a value is at its least or most on one way. `told` says by what some of it is a number now, though the
    rest may be unknown. `is_scaled`: comparisons tell more, but only of an index that does not wrap once it is
    multiplied. `others` are unknowns in it of which the other end is known, together. `way` are the blocks that this
    way came from where others meet it. `own` is what was added to the unknown rest wherever that was put together, but
    for what is a number itself on this way: that much more than its field's distance is no proof of anything. `rounds`
    is what the rounds of loops alone add to it, whatever else is told. `facts` are what is told of some bits of the
    unknown rest, or of all of them, on this way."""

    value: Value
    told: int = NOTHING
    others: tuple[tuple[Terms, int], ...] = ()
    is_scaled: bool = False
    way: tuple[tuple[int, int], ...] = ()
    own: int = 0
    rounds: int = 0
    facts: tuple[Fact, ...] = ()

    @property
    def is_part(self) -> bool:
        """Whether comparisons, or the ways that lead there, only tell this of a part of it."""
        return bool(self.told & TOLD and self.value.terms)

    @property
    def is_rest(self) -> bool:
        """The same, or only the rounds of loops."""
        return self.told != NOTHING and bool(self.value.terms)

    @property
    def is_by_rounds(self) -> bool:
        """Whether the rounds of loops tell some of it, and nothing else does."""
        return self.told == ROUNDS

    def moved(self, by: int) -> End:
        return replace(self, value=replace(self.value, const=self.value.const + by))

    def rounded(self, by: int) -> End:
        """With so much more by the rounds of a loop."""
        return replace(self.moved(by), told=self.told | ROUNDS, rounds=self.rounds + by)

    def may_be(self, ones: Collection[tuple[Symbol, int]] = ()) -> bool:
        """Whether the unknown rest of the value may be 0, but for some that are 1."""
        return all(most >= sum(own for symbol, own in ones if (symbol, own) in terms) for terms, most in self.others)


def summands(symbol: Symbol) -> Iterator[Symbol]:
    """What an unknown was put together from, or itself."""
    if symbol[0] == "sum":
        for part, _ in symbol[2].terms:
            yield from summands(part)
    else:
        yield symbol


def has_rounds(value: Value) -> bool:
    inner = [part for symbol, _ in value.terms if symbol[0] == "sum" for part, _ in symbol[2].terms]
    return any(symbol[0] == COUNT for symbol in (*inner, *(symbol for symbol, _ in value.terms)))


def rounds_in(ranges: Ranges, value: Value, end: int) -> int:
    """What the rounds of loops add to a value at its least or most. Nothing if no end of them is known."""
    found, _ = folded(ranges, Value(0, tuple(one for one in value.terms if one[0][0] == COUNT)), end, is_sure=False)
    return 0 if found.terms else found.const


def summed(one: End, other: End, factor: int) -> End:
    """With so many times what an unknown is on one way in its place: if that is a number, it is told there."""
    scaled = other.value.times(factor)
    total = scaled and one.value.plus(scaled)
    if total is None or total.const != one.value.const + other.value.const * factor:  # it wraps
        raise EndlessError
    others = tuple(
        (tuple((symbol, own * factor) for symbol, own in terms), number * factor) for terms, number in other.others
    )
    told, is_scaled = one.told | other.told, one.is_scaled or other.is_scaled
    told |= NOTHING if other.value.terms else TOLD
    own = one.own + (other.own * factor if other.value.terms else 0)
    rounds = one.rounds + other.rounds * factor
    return End(total, told, one.others + others, is_scaled, one.way + other.way, own, rounds, one.facts + other.facts)
