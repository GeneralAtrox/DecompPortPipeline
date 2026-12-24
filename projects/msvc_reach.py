"""Which references of a function stay in their variable though their distance leads out of it, as what the
registers hold tells. See `msvc_bounds` for the two shapes that compilers write.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import cached_property
from itertools import combinations

import capstone
from capstone.x86 import X86_OP_MEM

from core.schema import RelocSite
from projects.msvc_counts import COUNT, count_of
from projects.msvc_flow import MEET, State
from projects.msvc_loops import Origins
from projects.msvc_spans import LEAST, MOST, End, Spans
from projects.msvc_values import Symbol, Value, folded, most_of

_ENDLESS = 1 << 30  # bytes, where nobody knows how many


@dataclass(frozen=True, slots=True)
class _Walk:
    """A loop that goes on as long as its pointer into a variable is not at the end that `site` gives.
    `value` is the pointer there if it is told by the loop's count, and `pointers` are its unknowns."""

    site: RelocSite
    loop: int
    value: Value
    pointers: frozenset[Symbol]
    step: int


@dataclass(frozen=True, slots=True)
class _Read:
    """What an instruction reads or writes: `width` bytes at an address. `is_named` if its field gives the
    variable."""

    one: capstone.CsInsn
    state: State
    value: Value
    width: int
    is_named: bool


class Reach:
    def __init__(self, flow: Spans, sizes: Mapping[str, int]) -> None:
        self._flow, self._sizes = flow, sizes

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
        return is_read or all(
            self._is_ahead(read.value, read.one, read.state, name) for read in self._reads
            if any(each.base == name and {*value.terms} <= {*each.terms} for each in self._flow.sources(read.value))
        )  # fmt: skip

    def _is_ahead(self, value: Value, one: capstone.CsInsn, state: State, name: str) -> bool:
        """Whether an address with an index is not ahead of its variable."""
        size, most = self._sizes[name], most_of(state.ranges, value)
        if value.base not in (name, "") or not value.terms:
            return False
        # A count only leads down from where a loop has started. Of all else that is subtracted the most is asked for.
        factors = [own for symbol, own in value.terms if symbol[0] != COUNT or own > 0]
        if size < 2 * min(map(abs, factors), default=size):  # an index only makes sense for two elements or more
            return False
        if value.base and (min(factors, default=0) < 0 if most is None else not 0 <= most < size):
            return False
        ends = self._flow.ends(value, one, state, LEAST, name)
        if len(ends) == 1 and ends[0].is_part:
            return self._is_column(value, state, size)
        return bool(ends) and all(self._is_first(each, size) for each in ends)

    @staticmethod
    def _is_first(end: End, size: int) -> bool:
        """Whether the least that an address can be is in its variable. Of an unknown index nothing is known
        but that it may count from one: the address is then up to one element ahead, or one row and one
        element for a table of rows."""
        const, factors = end.value.const, sorted({own for _, own in end.value.terms})
        if not factors or const >= 0:
            return 0 <= const < size and not end.is_part and all(own > 0 for own in factors)
        if end.is_part or factors[0] < 0:
            return False
        ones = [some for count in range(1, len(factors) + 1) for some in combinations(factors, count)]
        return any(size >= 2 * some[-1] and 0 <= const + sum(some) < factors[0] for some in ones)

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
        for loop, step, pointers in self._loops_of(site, value):
            body = flow.loops[loop]
            on = [ways[way] for way in ways if way in body]
            if block not in body or len(ways) != 2 or len(on) != 1 or on[0] not in ("<", "!="):
                continue
            if on[0] == "!=" and not is_counted:
                if not self._is_met(site, found, step, loop):
                    continue
                flow.capped[value.terms[0][0]] = site.addend - value.const
            walk = _Walk(site, loop, value, pointers, step)
            if flow.top(value, one, state, site.target_name) is not None and self._reads_within(walk):
                return walk
        return None

    def _loops_of(self, site: RelocSite, value: Value) -> Iterator[tuple[int, int, frozenset[Symbol]]]:
        """(loop, step, unknowns that stand for the pointer) of each that may move a pointer up to the field."""
        flow, name = self._flow, site.target_name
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
        if origins is not None and origins.ways == (1,) and self._starts_well(site, value, origins):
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
    def _reads(self) -> list[_Read]:
        """All that is read or written at an address in a variable, or at one that differs from way to way."""
        return list(self._all_reads())

    def _all_reads(self) -> Iterator[_Read]:
        for head in sorted(self._flow.entry):
            for one, state in self._flow.states(head):
                for op in one.operands if one.mnemonic not in ("lea", "nop") else ():
                    value = self._flow.address(one, op, state) if op.type == X86_OP_MEM else None
                    if value and (value.base or any(symbol[0] == MEET for symbol, _ in value.terms)):
                        width = self._flow.width(one, op, state)
                        width = _ENDLESS if width is None else width
                        yield _Read(one, state.copy(), value, width, self._flow.is_named(one))

    def _is_of(self, value: Value, walk: _Walk) -> bool:
        """Whether an address is the walk's pointer, moved or not, or was made from it on some way."""
        name, size = walk.site.target_name, self._sizes[walk.site.target_name]
        for each in self._flow.sources(value):
            symbols = {symbol for symbol, _ in each.terms}
            if symbols & walk.pointers or each.base == name and count_of(walk.loop) in symbols:
                return True
            if each.base == name and not symbols and each.const >= size:  # behind the last round
                return True
        return False

    def _reads_within(self, walk: _Walk) -> bool:
        """Whether all that is read by the walk's pointer, or by one that was made from it, is in the
        variable: in the loop and behind it."""
        name = walk.site.target_name
        for read in self._reads:
            if read.is_named or not self._is_of(read.value, walk):
                continue
            top = self._flow.top(read.value, read.one, read.state, name)
            if top is None or top + read.width > self._sizes[name] and not self._is_of_next(read, walk, top):
                return False
            ends = self._flow.ends(read.value, read.one, read.state, LEAST, name)
            if not ends or any(each.value.const < 0 for each in ends):
                return False
        return True

    def _is_of_next(self, read: _Read, walk: _Walk, top: int) -> bool:
        """Whether only the last round could read one element too far, and does so only if the element that
        the pointer is at says so. Of a table whose elements belong together, the last one never does."""
        flow, block = self._flow, self._flow.block_of(read.one)
        if top + read.width > walk.site.addend + walk.step or walk.site.addend != self._sizes[walk.site.target_name]:
            return False
        at = Value(read.value.const - walk.step, read.value.terms, read.value.base)
        for asks in flow.loops[walk.loop] - {block}:
            ways = [way for way in flow.next[asks] if flow.reaches(way, block, asks)]
            if flow.is_over(asks, block) and len(ways) == 1 and len(flow.next[asks]) == 2 and flow.asks_of(asks, at):
                return True
        return False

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
        # MSVC may let the first jump of the loop use this comparison and the last one's in turn.
        if flow.next[block] == {loop}:
            return bool(ways)
        into = [loop] if loop in ways else [way for way in ways if flow.reaches(way, loop, block)]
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
