"""Whether an address that went into a function's instructions, its callees or memory may come back as an address: it is
read by, handed on, put where others may read it or given back, whole or in a sum.
"""
from __future__ import annotations

from collections.abc import Callable, Collection

from projects.msvc_made import ANYWHERE, FLAGS, FLOATS, UNNAMED, Made, Node
from projects.msvc_names import is_of_numbers
from projects.msvc_values import Symbol, Value

_POINTER = 4  # bytes


class Back(Made):
    def is_given_back(self, is_asked: Callable[[Value], bool], is_within: Callable[[Value, int], bool]) -> bool:
        """Whether anything that a function made, which was given an address that is asked for, may be an address
        again: it is read by, given to another function, or put where others may read it. That may be any other
        address, whatever type the function gives back, or a part of one, however few bits that has. Only what is
        known to read `is_within` a variable is none."""
        given = self._calls & self._of(self._given(is_asked), lambda one: one[0] in FLAGS)
        return self._is_seen(given, is_asked, is_within)

    def _is_seen(
        self, starts: Collection[Node], is_asked: Callable[[Value], bool], is_within: Callable[[Value, int], bool],
        but: Collection[Node] = frozenset(),
    ) -> bool:  # fmt: skip
        """Whether anything that was made of these, `but` for some, is used as an address may be. In a sum that is given
        back as a number, what is made of a number that a function gave is one as well."""
        some = self._of(starts, lambda one: one[0] in FLAGS) - but
        seen = [*self._shown, *(value for value, width in self._reads if not is_within(value, width))]
        if any(symbol in some for value in seen for symbol, _ in value.terms):
            return True
        others = self._of(starts, lambda one: one[0] in FLAGS or one in self._numbers) - but
        if self._flow.returned.is_float and FLOATS in self._of(starts, self._is_told_or_flag) - but:
            return True
        return any(
            symbol in (some if self._is_whole(value) else others)
            for value in self._back for symbol in self._put_back(value, is_asked)
        )  # fmt: skip

    def _is_told_or_flag(self, one: Node) -> bool:
        """Whether something is a number as a function's name says, a float that was read from memory, or no number."""
        return one in self._numbers or one[0] in ("loaded", *FLAGS)

    def _is_whole(self, value: Value) -> bool:
        """Whether what is given back may be an address as it is."""
        return self._flow.returned.is_address or [own for _, own in value.terms] == [1]

    def _put_back(self, value: Value, is_asked: Callable[[Value], bool]) -> set[Symbol]:
        """The unknowns in what the function gives back that may be of an address."""
        found = self._back[value]
        if self._is_whole(value):
            return found
        return {one for one, own in value.terms if one in found and not self._is_counted(one, own, is_asked)}

    def _is_counted(self, symbol: Symbol, factor: int, is_asked: Callable[[Value], bool]) -> bool:
        """Whether what is read from memory is only a number in a sum: an element of the very array whose address is
        asked for, if the array's name says that it has numbers, or a multiple of a local, of which nothing tells the
        type. The multiple of an address is none, nor that of what the function itself has made of one and put there."""
        place = symbol[2]
        if symbol[0] != "made" or not isinstance(place, Value):
            is_local = symbol[0] == "made" and isinstance(place, int) and abs(factor) != 1
            return is_local and not self._is_put_there(place, symbol[1], is_asked)
        origins = self._flow.origins(place) if is_asked(place) else None
        names = {root.base for root in origins.roots} if origins else {""}
        return all(is_of_numbers(name) and self._sizes.get(name, 0) > _POINTER for name in names)

    def _is_put_there(self, place: int, at: int, is_asked: Callable[[Value], bool]) -> bool:
        """Whether the function itself has put an address that is asked for on the stack ahead of an instruction, or
        what it or another function made of one: also by the address of what is read there, if that function had it."""
        puts = {node for by, node in self._puts.get(place // 4, ()) if self._is_behind(by, at)}
        given = self._given(is_asked)
        made = self._of(self._calls & self._of(given, lambda one: one[0] in FLAGS), self._is_told_or_flag)
        # What is read by an address that nobody knows is no more made of this one than of any other.
        made |= self._of(given, lambda one: one in (ANYWHERE, UNNAMED) or self._is_told_or_flag(one)) | {*given}
        if puts & made:
            return True
        return at in self._shared and any(self._is_behind(call[1], at) for call in self._writers & made)

    def is_found_again(self, is_asked: Callable[[Value], bool], is_within: Callable[[Value, int], bool],
                       is_well: Callable[[Value], bool]) -> bool:  # fmt: skip
        """The same for an address that is asked for and was put where nobody follows it: in a variable, or by an
        address that is not known. All that is read there may be it, and any function behind that may read it. What
        was only read is still the address, and may be used in ways that go `is_well` with it."""
        away = [here for here in self._away if any(map(is_asked, self._values[here]))]
        if not away:
            return False
        pools = {pool for here in away for pool in self._away[here]}
        calls = {one for one in self._calls if any(self._is_behind(here[1], one[1]) for here in away)}
        # Any function may have made another one of it by then: what is read behind one is no longer the same.
        late = {to for call in calls for to in self._next[call] if to[0] == "read"}
        plain = self._of(pools, lambda one: one[0] in ("at", "reached", *FLAGS) or one in late)
        if self._is_seen([*pools, *calls], is_asked, is_within, plain):
            return True
        used = [(value, dict(value.terms)) for value in (*self._shown, *(value for value, _ in self._reads))]
        used += [(value, self._put_back(value, is_asked)) for value in self._back]
        return any(symbol in plain for value, symbols in used for symbol in symbols if not is_well(value))
