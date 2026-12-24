"""Which references of a function stay in their variable though their distance leads out of it, as what the
registers hold tells. See `msvc_bounds` for the two shapes that compilers write.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import cached_property
from itertools import combinations

import capstone
from capstone.x86 import X86_OP_MEM

from core.schema import RelocSite
from projects.msvc_counts import COUNT, count_of
from projects.msvc_flow import MEET
from projects.msvc_loops import Origins
from projects.msvc_made import Made, Node
from projects.msvc_spans import LEAST, MOST, End, Spans
from projects.msvc_state import State
from projects.msvc_uses import Use, uses_of
from projects.msvc_values import Symbol, Value, folded, most_of


@dataclass(frozen=True, slots=True)
class _Walk:
    """A loop that goes on as long as its pointer into a variable is not at the end that `site` gives.
    `value` is the pointer there if it is told by the loop's count, and `pointers` are its unknowns."""

    site: RelocSite
    loop: int
    value: Value
    pointers: frozenset[Symbol]


class Reach:
    def __init__(self, flow: Spans, sizes: Mapping[str, int]) -> None:
        self._flow, self._sizes = flow, sizes
        self._kept: dict[str, bool] = {}

    def proven(self, odd: Sequence[RelocSite]) -> set[int]:
        found = {one.offset for one in odd if one.addend < 0 and self._is_brought_back(one)}
        ends: dict[tuple[str, int], list[RelocSite]] = defaultdict(list)
        for one in odd:
            if one.addend >= self._sizes[one.target_name]:
                ends[one.target_name, one.addend].append(one)
        for sites in ends.values():
            walks = [walk for one in sites if (walk := self._walk(one))]
            found |= {walk.site.offset for walk in walks}
            found |= {one.offset for one in sites if any(self._asks_for(one, walk) for walk in walks)}
        return found

    # --- a field within its variable -------------------------------------------------------------

    def led_out(self) -> set[int]:
        """The fields that are in their variables, but with a register beside them that is known to lead out."""
        flow, found = self._flow, set()
        for head in sorted(flow.entry):
            for one, state in flow.states(head):
                site = flow.named(one) if one.mnemonic not in ("lea", "nop") else None
                if site is None or not 0 <= site.addend < self._sizes.get(site.target_name, 0):
                    continue
                for op in one.operands:
                    is_indexed = op.type == X86_OP_MEM and (op.mem.base or op.mem.index)
                    value = flow.address(one, op, state) if is_indexed else None
                    if value and value.base == site.target_name and not self._is_in_field(value, one, state, op.size):
                        found.add(site.offset)
        return found

    def _is_in_field(self, value: Value, one: capstone.CsInsn, state: State, width: int) -> bool:
        """Whether nothing tells that an address leaves the variable that its field names, on any way. Of an unknown
        index nothing is known. That of a loop that may be left earlier is taken for one that was found."""
        size, name = self._sizes.get(value.base), value.base
        if size is None:
            return True
        most, least = (self._flow.ends(value, one, state, end, name, is_found=True) for end in (MOST, LEAST))
        is_beyond = any(not end.value.terms and end.value.const + width > size for end in most)
        return not is_beyond and not any(not end.value.terms and end.value.const < 0 for end in least)

    # --- a distance ahead of an array ------------------------------------------------------------

    def _is_brought_back(self, site: RelocSite) -> bool:
        """Whether a register that is added to the field brings the address back into the variable, by the
        least that it can be on every way that leads there, and by the least that a loop then makes of it."""
        one = self._flow.holder(site.offset)
        state = self._flow.before(one) if one is not None else None
        if state is None:
            return False
        if one.address + one.disp_offset == site.offset and one.disp_offset:
            op = next((op for op in one.operands if op.type == X86_OP_MEM), None)
            value = op and self._flow.address(one, op, state)
        elif one.mnemonic == "add" and one.address + one.imm_offset == site.offset:
            place = self._flow.place(one, one.operands[0], state)
            value = state.held[place].plus(Value(site.addend, (), site.target_name)) if place in state.held else None
        else:
            return False
        name, is_read = site.target_name, one.mnemonic not in ("lea", "add")
        if not value or not self._is_ahead(value, one, state, name):
            return False
        return is_read or self._is_kept(name)

    def _is_kept(self, name: str) -> bool:
        """Whether nothing leads ahead of a variable by its address, wherever that was made."""
        if name not in self._kept:
            is_lost = self._is_lost(lambda value: self._flow.is_from(value, name), lambda value: value.const >= 0)
            self._kept[name] = not is_lost and all(self._is_well_used(use, name) for use in self._uses)
        return self._kept[name]

    def _is_lost(self, is_asked: Callable[[Value], bool], is_well: Callable[[Value], bool]) -> bool:
        """Whether an address that is asked for may come back from a function or from memory as another one. What was
        put into memory as it is may be used from there if it `is_well` with a number added."""
        if self._made.is_given_back(is_asked, self._is_within):
            return True
        return self._made.is_found_again(
            is_asked, self._is_within,
            lambda value: not value.base and [own for _, own in value.terms] == [1] and is_well(value),
        )  # fmt: skip

    def _is_within(self, value: Value, width: int) -> bool:
        """Whether an index with few bits stays in its variable, whatever it is."""
        most, size = self._flow.small, self._sizes.get(value.base, 0)
        if value.const < 0 or any(own < 0 or symbol not in most for symbol, own in value.terms):
            return False
        return value.const + sum(most[symbol] * own for symbol, own in value.terms) + width <= size

    def _is_well_used(self, use: Use, name: str) -> bool:
        """Whether an address that was made from a variable's, by whatever index, is not ahead of it."""
        value, size = use.value, self._sizes[name]
        if not self._flow.is_from(value, name):
            return True
        if use.is_named:
            return self._is_in_field(value, use.one, use.state, use.width)
        if use.width is None:
            return False
        if value.base and not value.terms:
            return 0 <= value.const < size or value.const == size and not use.width
        return self._is_ahead(value, use.one, use.state, name)

    def _is_ahead(self, value: Value, one: capstone.CsInsn, state: State, name: str) -> bool:
        """Whether an address with an index is not ahead of its variable."""
        size, most = self._sizes[name], most_of(state.ranges, value)
        if value.base not in (name, "") or not value.terms:
            return value.base == name and 0 <= value.const < size
        # A count only leads down from where a loop has started. Of all else that is subtracted the most is asked for.
        factors = [own for symbol, own in value.terms if symbol[0] != COUNT or own > 0]
        if size < 2 * min(map(abs, factors), default=size):  # an index only makes sense for two elements or more
            return False
        if value.base and (min(factors, default=0) < 0 if most is None else not 0 <= most < size):
            return False
        ends = self._flow.ends(value, one, state, LEAST, name)
        if len(ends) == 1 and ends[0].is_part:
            return ends[0].may_be() and self._is_column(value, state, size)
        return bool(ends) and all(self._is_first(each, size) for each in ends)

    @staticmethod
    def _is_first(end: End, size: int) -> bool:
        """Whether the least that an address can be is in its variable. Of an unknown index nothing is known
        but that it may count from one: the address is then up to one element ahead, or one row and one
        element for a table of rows."""
        const, terms = end.value.const, end.value.terms
        factors = sorted({own for _, own in terms})
        if not factors or const >= 0:
            return 0 <= const < size and not end.is_part and all(own > 0 for own in factors) and end.may_be()
        if end.is_part or factors[0] < 0:
            return False
        some = [ones for count in range(1, len(factors) + 1) for ones in combinations(terms, count)]
        return any(
            size >= 2 * max(own for _, own in ones) and 0 <= const + sum(own for _, own in ones) < factors[0]
            and len({own for _, own in ones}) == len(ones) and end.may_be(ones) for ones in some
        )  # fmt: skip

    @staticmethod
    def _is_column(value: Value, state: State, size: int) -> bool:
        """The same for a table of rows of which only the column is known: it has to be one of the row's.
        Where nothing tells its most, it is at least counted from another column of the same row."""
        least, most = (folded(state.ranges, value, end)[0] for end in (LEAST, MOST))
        row = min((own for _, own in least.terms), default=-1)
        columns = [own for one, own in value.terms if one not in dict(least.terms)]
        if row < 0 or min(columns, default=-1) < 0 or row < 2 * max(columns) or size < 2 * row:
            return False
        if most.terms == least.terms:
            return 0 <= least.const <= most.const < row
        return 0 <= least.const < row and least.const - value.const < row

    # --- the end of an array ---------------------------------------------------------------------

    def _compared(self, site: RelocSite) -> tuple[capstone.CsInsn, State, Value] | None:
        """(the comparison with the field as a number, what is held there, what it is compared with)"""
        one = self._flow.holder(site.offset)
        if one is None or one.mnemonic != "cmp" or not one.imm_offset:
            return None
        state = self._flow.before(one)
        if state is None or site.offset != one.address + one.imm_offset:
            return None
        value = state.held.get(self._flow.place(one, one.operands[0], state))
        return (one, state, value) if value else None

    def _walk(self, site: RelocSite) -> _Walk | None:
        """The loop that ends by a comparison of its pointer with the field: it starts in the variable, only
        moves up, goes on where the pointer is not at the end yet, and reads nothing behind it."""
        found = self._compared(site)
        if found is None:
            return None
        (one, state, value), flow = found, self._flow
        block, ways, is_counted = flow.block_of(one), flow.relations(one), bool(value.base)
        for loop, step, pointers in self._loops_of(site, found):
            body = flow.loops[loop]
            on = [ways[way] for way in ways if way in body]
            if block not in body or len(ways) != 2 or len(on) != 1 or on[0] not in ("<", "!="):
                continue
            if on[0] == "!=" and not is_counted:
                if not self._is_met(site, found, step, loop):
                    continue
                flow.capped[value.terms[0][0]] = site.addend - value.const
            walk = _Walk(site, loop, value, pointers)
            if flow.top(value, one, state, site.target_name) is not None and self._stays_within(walk):
                return walk
        return None

    def _loops_of(
        self, site: RelocSite, found: tuple[capstone.CsInsn, State, Value]
    ) -> Iterator[tuple[int, int, frozenset[Symbol]]]:
        """(loop, step, unknowns that stand for the pointer) of each that may move a pointer up to the field."""
        flow, name, value = self._flow, site.target_name, found[2]
        if value.base:
            counts = {symbol[1]: own for symbol, own in value.terms if symbol[0] == COUNT}
            if value.base != name or len(counts) < len(value.terms) or min(counts.values(), default=0) <= 0:
                return
            for loop, step in sorted(counts.items()):
                forms = {symbol: flow.put(form) for symbol, form in flow.counted.items() if symbol[1] == loop}
                pointers = frozenset(
                    symbol for symbol, form in forms.items()
                    if (form.base, form.terms) == (name, value.terms) and value.const - form.const in (0, step)
                )  # fmt: skip
                if self._counts_well(site, value, step):
                    yield loop, step, pointers
            return
        origins = flow.origins(value)
        is_up = origins is not None and origins.ways == (1,)
        if is_up and self._starts_well(site, value, origins) and self._may_start(found, name):
            for loop in sorted({head for _, head, _ in origins.meets} & flow.loops.keys()):
                yield loop, origins.step, origins.meets

    def _starts_well(self, site: RelocSite, value: Value, origins: Origins) -> bool:
        """The end of a walk over a field of each element is that field's distance further on."""
        size, step = self._sizes[site.target_name], origins.step
        beyond = site.addend - size
        for root in origins.roots:
            start, factors = Value(root.const - value.const, root.terms), [own for _, own in root.terms]
            if root.base != site.target_name or size < 2 * min([step, *factors]):
                return False
            if beyond >= step or not self._is_first(End(start), size):
                return False
            if beyond and (start.const < beyond or any(one % step for one in (start.const - beyond, *factors))):
                return False
        return True

    def _may_start(self, found: tuple[capstone.CsInsn, State, Value], name: str) -> bool:
        """Whether nothing tells that a walk starts ahead of its variable, on any way that leads to it."""
        (one, state, value), size = found, self._sizes[name]
        ends = self._flow.ends(value, one, state, LEAST, name)
        return bool(ends) and all(self._is_first(each.moved(-value.const), size) for each in ends)

    def _counts_well(self, site: RelocSite, value: Value, step: int) -> bool:
        """The same for a pointer that is told by counts, which start at 0. What is compared may be one step
        behind where the round has begun."""
        size, factors = self._sizes[site.target_name], [own for _, own in value.terms]
        beyond = site.addend - size
        if beyond >= step or size < 2 * min(factors) or not beyond <= value.const < size + step:
            return False
        return not beyond or not any(one % step for one in (value.const - beyond, *factors))

    def _is_met(
        self, site: RelocSite, found: tuple[capstone.CsInsn, State, Value], step: int, loop: int
    ) -> bool:
        """Whether a loop that goes on until its pointer is the end does not step over it: every round moves
        it by the same step, and asks."""
        (one, _, value), flow = found, self._flow
        if len(value.terms) != 1 or value.terms[0][1] != 1 or value.terms[0][0][:2] != (MEET, loop):
            return False
        moved, block = Value(step, value.terms), flow.block_of(one)
        for back, state in flow.edges[loop].items():
            if back in flow.loops[loop]:
                if flow.held(state, value.terms[0][0][2]) != moved or not flow.is_over(block, back):
                    return False
        roots = flow.origins(value).roots
        left = [(site.addend - root.const, *(own for _, own in root.terms)) for root in roots]
        return all(each[0] >= 0 and not any(number % step for number in each) for each in left)

    @cached_property
    def _made(self) -> Made:
        return Made(self._flow)

    @cached_property
    def _uses(self) -> list[Use]:
        return list(uses_of(self._flow))

    def _is_of(self, value: Value, walk: _Walk, made: Collection[Node]) -> bool:
        """Whether an address is the walk's pointer, moved or not, or was made from it on some way, or of what
        was `made` of it by whatever else there is."""
        if any(symbol in made for symbol, _ in value.terms):
            return True
        name, size = walk.site.target_name, self._sizes[walk.site.target_name]
        if (sources := self._flow.sources(value)) is None:
            return True
        for each in sources:
            symbols = {symbol for symbol, _ in each.terms}
            weight = each.weight(name)
            if symbols & walk.pointers or weight and count_of(walk.loop) in symbols:
                return True
            if weight and (each.base != name or weight != 1):  # what is left of one tells not where it was
                return True
            if each.base == name and not symbols and each.const >= size:  # behind the last round
                return True
        return False

    def _stays_within(self, walk: _Walk) -> bool:
        """Whether all that is done with the walk's pointer, or with one that was made from it, is within the
        variable: in the loop and behind it. Nothing is known of an unknown index that it starts with, but any
        other one has to be told."""
        name, size = walk.site.target_name, self._sizes[walk.site.target_name]
        origins = self._flow.origins(walk.value)
        starts = [set(root.terms) for root in origins.roots] if origins else []
        unknowns, washed = {*walk.pointers, count_of(walk.loop)}, self._made.of_name(name)
        made, indexes = self._made.of_walk(unknowns), self._made.indexes_of_walk(unknowns)

        def is_walks(each: Value) -> bool:
            return self._is_of(each, walk, made) and self._flow.is_from(each, name)

        if self._is_lost(is_walks, lambda _: False):
            return False
        for use in self._uses:
            value, state = use.value, use.state
            if use.is_named and value.base == name:
                if not self._is_in_field(value, use.one, state, use.width):
                    return False
                if not any(symbol in indexes for symbol, _ in value.terms):
                    continue
            if not self._is_of(value, walk, made) or not self._flow.is_from(value, name):
                is_washed = use.width is not None and any(
                    symbol in washed and not self._made.is_small(symbol, own) for symbol, own in value.terms
                )
                if is_washed and self._is_of(value, walk, made):
                    return False
                continue
            state = self._flow.told_bits(state)
            top = self._flow.top(value, use.one, state, name) if use.width is not None else None
            # A walk over a field that nobody reads any more is still at its end.
            if top is None or top + use.width > (size if use.width else max(size, walk.site.addend)):
                return False
            ends = self._flow.ends(value, use.one, state, LEAST, name)
            if not ends or not all(self._is_from_start(each, starts) for each in ends):
                return False
        return True

    @staticmethod
    def _is_from_start(end: End, starts: Collection[set[tuple[Symbol, int]]]) -> bool:
        terms = {*end.value.terms}
        return end.value.const >= 0 and end.may_be() and (not terms or any(terms <= each for each in starts))

    def _asks_for(self, site: RelocSite, walk: _Walk) -> bool:
        """Whether a comparison with the end of a walk is of its very pointer, which can be there but no
        further, or asks ahead of the loop if it has a first round, with the value that it starts with."""
        found = self._compared(site)
        if found is None:
            return False
        (one, state, value), flow, loop = found, self._flow, walk.loop
        ways = flow.relations(one)
        if {"<=", ">"} & set(ways.values()):
            return False
        if self._is_pointer(value, walk):
            return flow.top(value, one, state, site.target_name) == site.addend
        block = flow.block_of(one)
        places = [place for _, head, place in walk.pointers if head == loop]
        if value.base != site.target_name or not flow.is_over(block, loop):
            return False
        if not any(value in flow.entering(loop, place) for place in places):
            return False
        # Only one of the ways may start the loop, be it straight or through the loop's own first jump, which MSVC
        # may let use this comparison and the last one's in turn. No way out of it leads back but through here.
        into = [way for way in ways if way == loop or flow.reaches(way, loop, block)]
        return len(ways) == 2 and len(into) == 1 and ways[into[0]] in ("<", "!=")

    def _is_pointer(self, value: Value, walk: _Walk) -> bool:
        """Whether a value is the pointer of a walk, on every way that leads to it."""
        origins = self._flow.origins(value)
        if origins is None:
            return False
        if not walk.value.base:
            is_moved = bool(origins.meets & walk.pointers) and origins.ways == (1,)
            return is_moved and self._flow.is_made_of(value, walk.pointers)
        if value == walk.value:
            return True
        end = Value(walk.site.addend, (), walk.site.target_name)
        rounds = [root for root in origins.roots if root != end]
        return bool(origins.meets and rounds) and not origins.step and all(
            (one.base, one.terms) == (end.base, walk.value.terms) for one in rounds
        )
