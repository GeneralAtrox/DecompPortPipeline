"""What is told of an unknown at an instruction, and what that tells of the ways that lead there.

An index is not always asked for by its own name. `v % 16` is one number where `v` is below 0 and another one where it
is not, and what is asked is the unknown where these ways meet. On each of them that tells of `v` again, or that no way
leads there. The same holds of a sum of two masks: it tells of each of them. """
from __future__ import annotations

from collections.abc import Collection, Iterator, Sequence
from functools import cached_property

from core.schema import RelocSite
from projects.msvc_counts import Counts
from projects.msvc_ends import summands
from projects.msvc_locals import Locals
from projects.msvc_looks import Fact, Look, in_common, nearer, opened, part_look
from projects.msvc_parts import Bits, look_of, whole_of
from projects.msvc_state import State
from projects.msvc_sums import apart
from projects.msvc_values import MEET, Range, Ranges, Symbol, Terms, Value, learned, least_of, most_of, told_of

_MOST_TOLD = 4  # rounds in which one number may tell of another


class Told(Counts):
    def __init__(self, code: bytes, sites: Sequence[RelocSite], own: Locals | None = None) -> None:
        super().__init__(code, sites, own)
        self._is_understood = own is not None  # else what the stack held may be forgotten
        self._bits: dict[tuple[int, int, bool], State] = {}  # {(block, the one before): what is held on that way}
        self._staying: dict[tuple[Symbol, int], bool] = {}  # {(unknown, block): whether it stays the same there}
        self._behind: dict[Symbol, set[Symbol]] = {}  # {where ways meet: all that it was put together from}

    @cached_property
    def has_far(self) -> bool:
        """Whether anything is told that is further away than any program is long: see `msvc_ranges`."""
        if any(self.bits_of(symbol, is_near=True) != known for symbol, known in self.exact.items()):
            return True
        return any(state.far or state.loose for state in self._states())

    def told_bits(self, state: State, *, is_near: bool = True) -> State:
        """What is held, with the ends of each unknown that has fewer bits than a register, or is a mask."""
        ranges = state.near() if is_near else state.ranges
        found = self.spread(ranges, state.bits, is_near=is_near)
        found = self.with_bits(ranges if found is None else found, is_near=is_near)
        told = self._told_on_all(found, state.bits, is_near=is_near)
        return state.copy(found if told is None else told)

    def _told_on_all(self, ranges: dict[Terms, Range], bits: Bits, *, is_near: bool) -> dict[Terms, Range] | None:
        """The ranges with all that sums tell of what is in them, and that of whatever has the same bits. None if they
        contradict each other."""
        found: dict[Terms, Range] | None = ranges
        for _ in range(_MOST_TOLD):
            if not any(len(key) > 1 or key[0][1] != 1 for key in found):
                break
            was, found = found, apart(found)
            if found is None or found == was:
                break
            found = self.spread(found, bits, is_near=is_near)
            found = found and dict(nearer(found, opened(was, found))) if is_near else found
            if found is None:
                break
        return found

    def facts(self, value: Value, ranges: Ranges) -> tuple[Fact, ...]:
        """All that is told of the bits of the one unknown in a value."""
        if len(value.terms) != 1:
            return ()
        symbol, found = value.terms[0][0], []
        own = look_of(symbol)
        for key, known in ranges.items():
            if len(key) == 1 and key[0][1] == 1:
                root, look = look_of(key[0][0]) or (key[0][0], Look())
                found += [Fact(symbol, look, known)] if root == symbol else []
                if own is not None and root == own[0] and (told := in_common(look, known, own[1])):
                    found.append(Fact(symbol, *told))
        for part in self.written_in(symbol):
            told = part.known(Range(least_of(ranges, part.value), most_of(ranges, part.value)))
            found.append(Fact(symbol, part_look(part.at, part.size), told))
        return tuple(found)

    # --- what nobody knows any more --------------------------------------------------------------

    def is_forgotten(self, value: Value) -> bool:
        """Whether an unknown was read from the stack where it is not understood what that holds, or where nobody knew
        any more where it ends: it is only unknown here, and may well be told by the code."""
        if self.split and any(one in self._all_split() for symbol, _ in value.terms for one in summands(symbol)):
            return True
        return any(self._is_forgotten(one) for symbol, _ in value.terms for one in _inner(symbol))

    def _all_split(self) -> set[Symbol]:
        """All that was asked for together with what stands beside it, wherever that came from."""
        found, waiting = set(), [*self.split]
        while waiting:
            if (one := waiting.pop()) not in found:
                found.add(one)
                waiting += [symbol for value in self.came_from(one) for symbol, _ in value.terms]
        return found

    def _is_forgotten(self, symbol: Symbol) -> bool:
        place = symbol[2][1] if isinstance(symbol[2], tuple) else symbol[2]
        if isinstance(place, Value) and len(place.terms) == 1:
            ((kind, _, register), own), = place.terms
            if own == 1 and (register == "esp" or (kind, register) == ("in", "ebp")):
                return True
        return symbol in self.forgotten or isinstance(place, int) and not self._is_understood

    # --- the ways into a block -------------------------------------------------------------------

    def _told_on(self, head: int, before: int, *, is_near: bool) -> State:
        """The same as `told_bits` for what is held on a way into a block."""
        key = head, before, is_near
        if key not in self._bits:
            self._bits[key] = self.told_bits(self.edges[head][before], is_near=is_near)
        return self._bits[key]

    def _known_on(
        self, meet: Symbol, state: State, ranges: Ranges, block: int, *, is_near: bool = True
    ) -> Ranges | None:
        """What is known on one way into the block of a meet, and of that what is known behind it. None if that
        can't be. A value that was made of itself may be of an earlier round than what is known behind the
        block: only what stays the same in all rounds then tells of it."""
        found: Ranges | None = state.ranges
        head, is_carried = meet[1], self.is_carried(meet)
        for key, known in ranges.items() if self.is_over(head, block) else ():
            if is_carried and not all(self.is_steady(symbol, head) for symbol, _ in key):
                continue
            came = {symbol: self._came_on(symbol, state) for symbol, _ in key if _is_met(symbol, head)}
            if None in came.values() or not all(symbol in came or self._stays(symbol, head) for symbol, _ in key):
                continue
            value = Value(0, key).renamed(came)
            if value is not None:
                found = learned(found, value, known) if came else told_of(found, key, known)
            if found is None:
                return None
        if found == state.ranges:
            return found
        was, found = found, self.spread(found, state.bits, is_near=is_near)
        if found is None:
            return None
        found = dict(nearer(found, opened(was, found))) if is_near else found
        return self._told_on_all(found, state.bits, is_near=is_near)

    def _came_on(self, symbol: Symbol, state: State) -> Value | None:
        """What an unknown of a block, or some bits of one, was on a way into it."""
        root, look = look_of(symbol) or (symbol, Look())
        came = self.held(state, root[2])
        if look == Look():
            return came
        moved = came and Value(look.more).plus(came.times(look.way))
        return self.looked(moved, look._replace(more=0, way=1), state.bits) if moved else None

    def _stays(self, symbol: Symbol, head: int) -> bool:
        """Whether an unknown still stands for the same behind the start of a block as ahead of it: it is only
        made again by going through that block again."""
        if (symbol, head) not in self._staying:
            home = self.home(symbol)
            is_over = home is None or home != head and home in self.entry and self.is_over(home, head)
            self._staying[symbol, head] = is_over
        return self._staying[symbol, head]

    def told_ahead(
        self, value: Value, ranges: Ranges, block: int, but: Collection[int], *, is_near: bool
    ) -> tuple[int, list[tuple[Ranges, int]]] | None:
        """(a block, what is known on each way into it that may have been taken, with the block that this one comes
        from) where the ways meet of which something is told in the ranges, and may tell of what is in the value: the
        last such one ahead of a block, `but` for some. None if there is none."""
        roots = {_root(symbol) for symbol, _ in value.terms}
        heads: dict[int, Symbol] = {}
        for symbol in {_root(symbol) for key in ranges for symbol, _ in key}:
            head = symbol[1]
            if symbol[0] == MEET and head not in but and head in self.entry and self.is_over(head, block):
                heads.setdefault(head, symbol)
        for head in sorted(heads, key=lambda one: -len(self._over[one])):
            if not all(self._stays(symbol, head) for symbol, _ in value.terms):
                continue
            meets = {one for key in ranges for symbol, _ in key if (one := _root(symbol))[:2] == (MEET, head)}
            if any(roots & self._put_together(one) for one in meets) or self._is_told_ahead(roots, ranges, head):
                ways = []
                for before in self.edges[head]:
                    state = self._told_on(head, before, is_near=is_near)
                    known = self._known_on(heads[head], state, ranges, block, is_near=is_near)
                    ways += [] if known is None else [(known, before)]
                return head, ways
        return None

    def _is_told_ahead(self, roots: Collection[Symbol], ranges: Ranges, head: int) -> bool:
        """Whether a way into a block tells more of some unknowns than is known behind it."""
        return any(
            known != ranges.get(key) for state in self.edges[head].values() for key, known in state.ranges.items()
            if any(_root(symbol) in roots for symbol, _ in key)
        )  # fmt: skip

    def _put_together(self, meet: Symbol) -> set[Symbol]:
        """All that an unknown was put together from where ways met, or is some bits of."""
        if meet not in self._behind:
            found, waiting = set(), [meet]
            while waiting:
                if (one := waiting.pop()) in found:
                    continue
                found.add(one)
                waiting += [_root(symbol) for came in self.came_from(one) for symbol, _ in came.terms]
                for state in self.edges[one[1]].values() if one[0] == MEET else ():
                    held = self.held(state, one[2])
                    symbols = [symbol for symbol, _ in held.terms] if held else []
                    waiting += [state.bits[symbol][0] for symbol in symbols if symbol in state.bits]
            self._behind[meet] = found
        return self._behind[meet]


def _root(symbol: Symbol) -> Symbol:
    """The unknown that another one is some bits of, or itself."""
    while (whole := whole_of(symbol)) is not None:
        symbol = whole
    return symbol


def _is_met(symbol: Symbol, head: int) -> bool:
    return (whole_of(symbol) or symbol)[:2] == (MEET, head)


def _inner(symbol: Symbol) -> Iterator[Symbol]:
    """What an unknown was put together from, or is a part of, or itself."""
    for one in summands(symbol):
        whole = whole_of(one)
        yield from [one] if whole is None else _inner(whole)
