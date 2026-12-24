"""Which references of a unit lead out of the variable that they name, and which variables would share
a byte.

The linker only adds a reference's distance to its variable's address. `z_local[1]` of an array of one
element is then the same code as the variable behind it, and a wrong function that says so fits the
program. Where a variable ends is known from the compiled unit, whoever vouches for its address.

Compilers do write such distances for right code. Two are taken, if what the registers hold proves them:
- `array[i - 1]` is a distance ahead of the array, with a register that brings it back into it. Either the
  code tells the least that the index can be, by a comparison, a `switch` or where a loop starts, or the
  distance is no longer than one element, of an array of two or more: indexes may count from one.
- A loop over an array compares its pointer with the array's end, where nothing is read. The pointer has to
  start in the same array, to move towards the end, and to leave the loop by that comparison. A walk over
  a field of each element ends as far behind the array as that field stands in its element.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Collection, Mapping, Sequence

import capstone
from capstone.x86 import X86_OP_MEM

from core.schema import RelocSite
from formats import ObjectUnit
from formats.base import SymbolDef
from matching.reloc_compare import without_local_index
from projects.msvc_loops import Loops
from projects.msvc_values import Ranges, Value, least_of, most_of

ADDRESS = "IMAGE_REL_I386_DIR32"


class VariableBounds:
    """The size of every variable that a unit defines, `static` or not.

    In an object a variable without a value seems to hold the place of an unused one behind it. `listed`
    gives the true sizes, and is only asked where they matter: see `msvc_listing`."""

    def __init__(self, unit: ObjectUnit, listed: Callable[[], Mapping[str, int]]) -> None:
        self._listed, empty = listed, {section.index for section in unit.sections if section.bss}
        self._empty = {symbol.name for symbol in unit.symbols if symbol.section_index in empty}
        code = {section.index for section in unit.sections if section.executable}
        self._sizes = {
            symbol.name: symbol.size for symbol in unit.symbols
            if symbol.size > 0 and not symbol.is_function and not symbol.name.startswith(".")
            and symbol.section_index not in code
            and (symbol.section_index is not None or symbol.storage_class == "common")
        }  # fmt: skip

    def _size(self, name: str) -> int:
        size = self._sizes[name]
        return min(size, self._listed().get(without_local_index(name), size)) if name in self._empty else size

    def _is_inside(self, site: RelocSite) -> bool:
        size = self._sizes[site.target_name]
        return 0 <= site.addend < size and (not site.addend or site.addend < self._size(site.target_name))

    def outside(
        self, code: bytes, sites: Sequence[RelocSite], is_code: bool = True
    ) -> dict[int, str]:
        """{offset of a site: its variable} of each that leads out of its variable, unless the code shows
        that it is one of the two. The `code` starts with an instruction, or is data."""
        odd = [
            one for one in sites
            if one.kind == ADDRESS and one.target_name in self._sizes and not self._is_inside(one)
        ]  # fmt: skip
        if odd and is_code:
            sizes = {one.target_name: self._size(one.target_name) for one in odd}
            proven = _Reach(Loops(code, sites), sizes).proven(odd)
            odd = [one for one in odd if one.offset not in proven]
        return {one.offset: one.target_name for one in odd}


class _Reach:
    """Which references of a function stay in their variable, as what the registers hold tells."""

    def __init__(self, flow: Loops, sizes: Mapping[str, int]) -> None:
        self._flow, self._sizes = flow, sizes

    def proven(self, odd: Sequence[RelocSite]) -> set[int]:
        ends = [one for one in odd if one.addend >= self._sizes[one.target_name]]
        found = {one.offset for one in odd if one.addend < 0 and self._is_brought_back(one)}
        loops_to: dict[tuple[str, int], set[int]] = defaultdict(set)
        for one in ends:
            loops_to[one.target_name, one.addend] |= self._walks_to(one)
        return found | {
            one.offset for one in ends
            if any(self._asks_for(one, loop) for loop in loops_to[one.target_name, one.addend])
        }  # fmt: skip

    # --- a distance ahead of an array ------------------------------------------------------------

    def _is_brought_back(self, site: RelocSite) -> bool:
        """Whether a register that is added to the field brings the address back into the variable."""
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
        if not value or value.base != site.target_name or not value.terms:
            return False
        return self._is_in(value, state.ranges) or self._is_moved_in(value, state.ranges)

    def _is_moved_in(self, value: Value, ranges: Ranges) -> bool:
        """The same for what a loop moves in one direction: it starts in the variable."""
        found = self._flow.origins(value)
        if found is None or len(found.ways) != 1:
            return False
        return all(self._is_in(root, ranges, found.step) for root in found.roots)

    def _is_in(self, value: Value, ranges: Ranges = {}, step: int = 0) -> bool:  # noqa: B006
        """Whether the least address that a value can have is in its variable. Of an unknown index
        nothing is known but that it may count from one: the field is then no further ahead than
        one element is long. An index only makes sense for two elements or more."""
        size, strides = self._sizes[value.base], sorted({f for _, f in value.terms if f > 0} | {step} - {0})
        least, most = least_of(ranges, value), most_of(ranges, value)
        if most is not None and not 0 <= most < size:
            return False
        if strides and size < 2 * strides[0]:
            return False
        if 0 <= value.const < size and not least or least and 0 <= least.const < size:
            return True
        if least and least.const >= size:
            return False
        one = next((stride for stride in strides if stride >= -value.const), None)
        if one is None:  # each index of a table of rows may count from one
            rows = [strides[-1]] if strides else [0]
            rows += [stride for stride in reversed(strides) if 2 * stride <= rows[0]][:1]
            one = strides[-1] if -value.const <= sum(rows) and len(rows) > 1 else None
        return value.const < 0 and one is not None and size >= 2 * one

    # --- the end of an array ---------------------------------------------------------------------

    def _compared(self, site: RelocSite) -> tuple[capstone.CsInsn, Value] | None:
        """(the comparison with the field as a number, the value that is compared with it)"""
        one = self._flow.holder(site.offset)
        if one is None or one.mnemonic != "cmp" or not one.imm_offset:
            return None
        state = self._flow.before(one)
        if state is None or site.offset != one.address + one.imm_offset:
            return None
        value = state.held.get(self._flow.place(one, one.operands[0], state))
        return (one, value) if value else None

    def _walks_to(self, site: RelocSite) -> set[int]:
        """The loops that go on or end by a comparison of their pointer into the variable with the field.
        The end of a walk over a field of each element is that field's distance further on."""
        found = self._compared(site)
        origins = self._flow.origins(found[1]) if found else None
        if origins is None or origins.ways != (1,):
            return set()
        (one, value), step = found, origins.step
        beyond = site.addend - self._sizes[site.target_name]
        starts = [Value(root.const - value.const, root.terms, root.base) for root in origins.roots]
        if beyond >= step or not all(
            start.base == site.target_name and self._is_in(start, {}, step)
            and (not beyond or start.const >= beyond and not (start.const - beyond) % step)
            for start in starts
        ):  # fmt: skip
            return set()
        block, ways = self._flow.block_of(one), self._flow.ways_out(one)
        loops = {head: self._flow.loops[head] for head in origins.meets & self._flow.loops.keys()}
        return {head for head, body in loops.items() if block in body and len(ways & body) == 1 < len(ways)}

    def _asks_for(self, site: RelocSite, loop: int) -> bool:
        """Whether a comparison with the end that a loop walks to is of that loop's pointer, or asks
        ahead of the loop if it has a first round, with the value that it starts with."""
        found = self._compared(site)
        if found is None:
            return False
        (one, value), flow = found, self._flow
        origins = flow.origins(value)
        if origins and loop in origins.meets:
            return all(root.base == site.target_name for root in origins.roots)
        block, ways = flow.block_of(one), flow.ways_out(one)
        if value.base != site.target_name or not flow.is_over(block, loop):
            return False
        is_start = any(value in flow.entering(loop, place) for place in flow.met_at(loop))
        # MSVC may let the first jump of the loop use this comparison and the last one's in turn.
        is_shared = flow.next[block] == {loop}
        is_choice = len(ways) == 2 and (loop in ways or sum(flow.reaches(way, loop, block) for way in ways) == 1)
        return is_start and (is_shared or is_choice)


def sharing(variables: Mapping[str, SymbolDef], places: Collection[tuple[str, int]]) -> set[str]:
    """The variables that share a byte with another one, if they are at these addresses. One that is
    said to be at several still takes up the bytes at each of them."""
    found: set[str] = set()
    open_: list[tuple[int, str]] = []  # (end, name) of those that reach the address
    for name, start in sorted(places, key=lambda one: one[1]):
        open_ = [one for one in open_ if one[0] > start]
        if others := {other for _, other in open_ if other != name}:
            found |= {name, *others}
        open_.append((start + max(variables[name].size, 1), name))
    return found


def addresses_of(places: Collection[tuple[SymbolDef, int]]) -> dict[int | str, set[int]]:
    """{section, or name of a variable: where it is, by each of the places}"""
    found: dict[int | str, set[int]] = defaultdict(set)
    for variable, address in places:
        found[variable.section_index].add(address - variable.offset)
        found[variable.name].add(address)
    return found
