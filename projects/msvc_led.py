"""Which fields within their variables make a pointer that is told to leave them: by a register beside the field, or
once the address was loaded, moved, kept where ways meet, handed on or read by. Of an unknown index nothing is told.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Mapping, Sequence
from typing import NamedTuple

import capstone
from capstone.x86 import X86_OP_MEM

from arch.base import DecoderPool
from core.schema import RelocSite
from projects.msvc_ends import LEAST, MOST, End, has_rounds
from projects.msvc_looks import may_be_in
from projects.msvc_spans import Spans
from projects.msvc_state import State
from projects.msvc_uses import ENDLESS, Use
from projects.msvc_values import MEET, START, Value

# No program is that long: a number so far from one of its variables is the address of no other one, but a mere number
# until it is read by.
_FURTHEST = 1 << 27
# What an instruction alone makes of a number of which nothing is told has its ends further apart than that.
_WIDE = 1 << 23
_DECODERS = DecoderPool(capstone.CS_ARCH_X86, capstone.CS_MODE_32)


class Field(NamedTuple):
    """How many bytes an instruction reads or writes at the very address that a relocated field gives, or 0 if it only
    takes the address or adds a register to it, and whether anything but those bytes may then be used by it."""

    width: int
    is_pointer: bool


def fields_of(code: bytes) -> dict[int, Field]:
    """{where a field is: what its instruction does with it} of all in the code."""
    found: dict[int, Field] = {}
    for one in _DECODERS.get(detail=True).disasm(code, 0):
        if one.id and one.imm_offset:
            found[one.address + one.imm_offset] = Field(0, True)
        if one.id and one.disp_offset:
            op = next((op for op in one.operands if op.type == X86_OP_MEM), None)
            if op is not None:
                is_pointer = one.mnemonic == "lea" or bool(op.mem.base or op.mem.index)
                width = 0 if one.mnemonic in ("lea", "nop") else op.size
                found[one.address + one.disp_offset] = Field(width, is_pointer)
    return found


def is_within_as_told(
    flow: Spans, value: Value, use: Use, state: State, sizes: Mapping[str, int], name: str = ""
) -> bool:
    """Whether nothing tells that an address leaves its variable, or the one of that name, on any way: no comparison,
    and no instruction that leaves only some bits. Of an unknown index nothing is known, but what loops add to it
    has to fit into the variable. What is only handed on is read by at least a byte, and what is
    only kept may be the end. What the stack was known to hold and nobody knows any more is no unknown index: what the code
    tells of it is lost. What it tells of some bits of an index has to leave one that is in the variable."""
    name = name or value.base
    if (size := sizes.get(name)) is None:
        return True
    width = _width(use)
    if value.base == name and not may_be_in(value, flow.facts(value, flow.told_bits(state).ranges), size - width):
        return False
    if flow.has_far and _is_beside(flow, value, use, state, name, size - width):
        return False
    for end in (MOST, LEAST):
        ends = flow.ends(value, use.one, state, end, name, is_sure=False, last=size - width)
        if any(map(flow.is_forgotten, [each.value for each in ends] or flow.sources(value) or [value])):
            return False
        for each in ends:
            number = each.value.const
            if not may_be_in(each.value, each.facts, size - width):
                return False
            if each.value.terms or not use.is_read and abs(number) >= _FURTHEST:
                continue
            if _is_out(flow, number, value, name, end, size - width):
                return False
    span = _span(flow, value, use, state, name, size - width)
    return span <= size - width or not use.is_read and span >= _FURTHEST


def _is_out(flow: Spans, number: int, value: Value, name: str, end: int, last: int) -> bool:
    """Whether an end of an address, and the next one that is whole steps from its start, is in no place of a
    variable."""
    if 0 <= number <= last:
        return False
    on_step = flow.on_step(number, value, name, end)
    return on_step is None or not 0 <= on_step <= last


def _is_beside(flow: Spans, value: Value, use: Use, state: State, name: str, last: int) -> bool:
    """Whether an address is told to be behind the last one of a variable, or ahead of its first one, with ends that are
    further away than any program is long. That an index may be so far away tells nothing. That it has to be does, and
    so does either end where both are told and close together."""
    ends = [
        flow.ends(value, use.one, state, end, name, is_sure=False, is_by_way=True, is_near=False, last=last)
        for end in (LEAST, MOST)
    ]  # fmt: skip
    if any(not may_be_in(each.value, each.facts, last) for some in ends for each in some):
        return True
    lows, highs = ([(each.value.const, each.way) for each in some if not each.value.terms] for some in ends)
    if not use.is_read:
        lows, highs = ([one for one in some if abs(one[0]) < _FURTHEST] for some in (lows, highs))
    if any(least > last for least, _ in lows) or any(most < 0 for most, _ in highs):
        return True
    loose = loose_end(flow, value, use, state, name)
    return any(
        _is_out(flow, least, value, name, LEAST, last)
        or most != loose and _is_out(flow, most, value, name, MOST, last)
        for least, way in lows for most, other in highs if way == other and most - least < _WIDE
    )  # fmt: skip


def loose_end(flow: Spans, value: Value, use: Use, state: State, name: str) -> int | None:
    """Where an address in a variable is at its most if that is only told by how few bits its index has: one that is in an
    array as it is, with nothing added but the place of a field, and no multiple of one. All else is judged by the ends
    that it has."""
    if value.base != name or len(value.terms) != 1:
        return None
    ((symbol, own),) = value.terms
    most, last = state.loose.get(((symbol, 1),)), value.const + max(_width(use), 1) - 1
    if most is None or value.const < 0 or not {own} & {*flow.rows(name, value.const)} & {*flow.rows(name, last)}:
        return None
    return value.const + own * most


def _span(flow: Spans, value: Value, use: Use, state: State, name: str, last: int) -> int:
    """How far the rounds of loops move an address at most that starts at an unknown index: wherever that is, the first
    round uses the one end, and the last round the other one. Whatever else is told of the address, the rounds move it.
    Of one that starts at a known index it is how far they move it from the first place, or from the last one
    downwards."""
    value = flow.in_rounds(value) or value
    ends = [flow.ends(value, use.one, state, end, name, is_sure=False, is_moved=True) for end in (LEAST, MOST)]
    known = [
        end.value.const if side == MOST else last - end.value.const
        for side in (LEAST, MOST) for end in ends[side]
        if end.rounds and not end.value.terms and _is_out(flow, end.value.const, value, name, side, last)
    ]  # fmt: skip
    return max((*known, *(
        high.value.const - low.value.const if low.is_by_rounds and high.is_by_rounds else high.rounds - low.rounds
        for low in ends[0] for high in ends[1] if low.value.terms == high.value.terms and low.value.terms
    )), default=0)  # fmt: skip


def _width(use: Use) -> int:
    """How many bytes are surely used at an address."""
    width = use.width if use.width is not None else 0
    return 1 if width == ENDLESS or width and not use.is_read else width


def _is_in_row(value: Value, end: End, size: int, width: int) -> bool | None:
    """Whether the column of an address in a table of rows is one of the row's, with all bytes that are used there,
    where `end` tells it and only the row is unknown. None if what is unknown there is no row of what is told, but a
    part of it, say."""
    rows = Counter(own for _, own in end.value.terms)
    columns, row = Counter(own for _, own in value.terms) - rows, min(rows, default=0)
    if row <= 0 or min(columns, default=0) <= 0 or row < 2 * max(columns) or size < 2 * row:
        return None
    return 0 <= end.value.const <= row - max(width, 1)


def are_columns(flow: Spans, use: Use, state: State, name: str, size: int, ends: list[End], *, is_field: bool) -> bool:
    """Whether an address in a table of rows of which only the column is known, on some of the ways, is in its row
    there, at its most as well. `ends` are the least of it. The most has to be told on each way that tells the least, be it
    by the rounds of a loop. What is told of no column still has to fit into the variable. `is_field`: the address is
    that of a field ahead of its variable, which only what is told brings back, whatever is unknown beside it."""
    value, width = use.value, _width(use)
    in_row = {end: _is_in_row(value, end, size, width) for end in ends if end.is_rest}
    parts = [end for end in in_row if end.is_part or end.value.const >= 0 and (is_field or in_row[end] is not None)]
    for end in (*in_row, *flow.ends(value, use.one, state, MOST, name, is_sure=False)):
        is_in = _is_in_row(value, end, size, width) if end.is_rest else True
        if is_in is False or is_in is None and end.value.const > size - max(width, 1):
            return False
    if not all(end.may_be() and (in_row[end] or not end.is_part) for end in parts):
        return False
    if not parts:
        return True
    most = flow.ends(value, use.one, state, MOST, name, is_by_way=True)
    least_told, most_told, least_open, most_open = (
        {(each.way, each.value.terms) for each in some if each.is_rest == is_rest}
        for is_rest in (True, False) for some in (ends, most)
    )  # fmt: skip
    return least_told <= most_told and most_open <= least_open


def is_lifted(value: Value, end: End, addend: int) -> bool:
    """Whether a field ahead of its variable is only brought back by a number that was added to an index of which
    nothing is known: that may be any other variable's. What is no further ahead than one element is an index that may
    count from one, whatever it was made of, unless a way added that number to it where others meet it. The number that a
    loop starts from is told, but not apart from what is added to its row: there one element, or one row, is enough."""
    if not end.value.terms or end.own <= addend:
        return False
    is_far = -addend > min(abs(own) for _, own in end.value.terms)
    return is_far or bool(end.way) and not has_rounds(value)


def led_out(flow: Spans, sizes: Mapping[str, int], uses: Collection[Use]) -> set[int]:
    """The fields of each variable that is left by an address which was made from its own. It is told of the use's own
    field if that names the variable, and else of all that give its address away."""
    made: dict[str, list[int]] = {}
    for head in sorted(flow.entry):
        for one, _ in flow.states(head):
            for site, is_pointer in _named(flow, one):
                if site.target_name in sizes and 0 <= site.addend < sizes[site.target_name] and is_pointer:
                    made.setdefault(site.target_name, []).append(site.offset)
    found: set[int] = set()
    for use in uses:
        if use.width is None:
            continue
        for name in _names(flow, use.value, made):
            if not is_within_as_told(flow, use.value, use, use.state, sizes, name):
                own = flow.named(use.one) if use.is_named else None
                found |= {own.offset} if own is not None and own.offset in made[name] else {*made[name]}
    return found


def _named(flow: Spans, one: capstone.CsInsn) -> list[tuple[RelocSite, bool]]:
    """(field of an instruction, whether it is more than the bytes at that address)"""
    found = [(flow.number_site(one), True)]
    if (site := flow.named(one)) is not None:
        op = next((op for op in one.operands if op.type == X86_OP_MEM), None)
        found.append((site, one.mnemonic == "lea" or op is not None and bool(op.mem.base or op.mem.index)))
    return [(site, is_pointer) for site, is_pointer in found if site is not None]


def _names(flow: Spans, value: Value, made: Collection[str]) -> Sequence[str]:
    """The variables whose address a value may be, or have in it."""
    if value.base:
        return [value.base] if value.base in made else []
    if not any(symbol[0] in (MEET, START) for symbol, _ in value.terms):
        return []
    return [name for name in made if flow.is_from(value, name)]
