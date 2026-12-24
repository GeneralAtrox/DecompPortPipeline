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
from projects.msvc_spans import LEAST, MOST, End, Spans
from projects.msvc_state import State
from projects.msvc_uses import ENDLESS, Use
from projects.msvc_values import MEET, START, Value

# No program is that long: a number so far from one of its variables is the address of no other one, but a mere number
# until it is read by.
_FURTHEST = 1 << 27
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
    and no instruction that leaves only some bits. Of an unknown index nothing is known. What is only handed on is read
    by at least a byte, and what is only kept may be the end."""
    name = name or value.base
    if (size := sizes.get(name)) is None:
        return True
    width = use.width if use.width is not None else 0
    width = 1 if width == ENDLESS or width and not use.is_read else width
    for end in (MOST, LEAST):
        for each in flow.ends(value, use.one, state, end, name, is_sure=False):
            number = each.value.const
            if each.value.terms or not use.is_read and abs(number) >= _FURTHEST:
                continue
            if not 0 <= number <= size - width:
                on_step = flow.on_step(number, value, name, end)
                if on_step is None or not 0 <= on_step <= size - width:
                    return False
    return True


def is_in_row(value: Value, end: End, size: int) -> bool | None:
    """Whether the column of an address in a table of rows is one of the row's, where `end` tells it and only the row is
    unknown. None if what is unknown there is no row of what is told, but a part of it, say."""
    rows = Counter(own for _, own in end.value.terms)
    columns, row = Counter(own for _, own in value.terms) - rows, min(rows, default=0)
    if row <= 0 or min(columns, default=0) <= 0 or row < 2 * max(columns) or size < 2 * row:
        return None
    return 0 <= end.value.const < row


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
