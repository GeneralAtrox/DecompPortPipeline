"""What of one unit matches the original: its functions, and its data by the section that it stands in.

A linked program only tells of functions, and a report often of no more than a share of each section. A variable that
lost its value, its size or its section has to be missed by its name.
"""
from __future__ import annotations

import re

from arch import get_adapter
from core.schema import SliceRecord
from formats import FormatError
from formats.base import SymbolDef
from formats.object_unit import ObjectUnit
from matching.fast_verify import verify_slice
from matching.reloc_compare import RelocComparer

_SECTIONS = re.compile(r"\.(?:text|data|rdata|bss|sdata2?|sbss2?|rodata|ctors|dtors|CRT)(?:\$\w+)?", re.IGNORECASE)
# Numbered by the compiler or by the reader of the object, so another one may have the name after any change.
_NUMBERED = re.compile(r"_?\$[A-Z]+\d+|.*#\d+|\.\w.*|(?:gap|pad)_\w+")
_PADDING = 8  # the most that aligns the next variable, which the sizes in an object may hold


def _base(section: str) -> str:
    return section.partition("$")[0].lower()


def _same_size(target: int, compiled: int) -> bool:
    return target <= compiled < target + _PADDING


def same_data(target: SliceRecord, compiled: SliceRecord) -> bool:
    """Every byte and every reference. Zeros at the end that only align the next variable do not count."""
    if not _same_size(target.size, compiled.size) or any(compiled.raw_bytes[target.size :]):
        return False
    ours, theirs = get_adapter(target.arch), get_adapter(compiled.arch)
    codes = [a.mask_relocs(r.raw_bytes, r.relocs)[: target.size] for a, r in ((ours, target), (theirs, compiled))]
    if codes[0] != codes[1]:
        return False
    return not list(RelocComparer(ours, theirs, (target, compiled)).compare(target.relocs, compiled.relocs, int))


def _is_same(target: ObjectUnit, compiled: ObjectUnit, one: SymbolDef, other: SymbolDef) -> bool:
    if other.section is None or _base(one.section) != _base(other.section):
        return False
    if _base(one.section) in (".bss", ".sbss", ".sbss2"):
        return _same_size(one.size, other.size)
    slices = target.slice_symbol(one.name), compiled.slice_symbol(one.name)
    return verify_slice(*slices).verified if one.is_function else same_data(*slices)


def matched_items(target: ObjectUnit, compiled: ObjectUnit) -> frozenset[str]:
    """`<section> <symbol>` of all that is the same in both. `target` is cut out of the original."""
    theirs = {symbol.name: symbol for symbol in compiled.symbols if symbol.section_index and symbol.size}
    found = set()
    for one in target.symbols:
        if not (one.section_index and one.size and one.section and _SECTIONS.fullmatch(one.section)):
            continue
        if _NUMBERED.fullmatch(one.name) or (other := theirs.get(one.name)) is None:
            continue
        try:
            if _is_same(target, compiled, one, other):
                found.add(f"{one.section} {one.name}")
        except FormatError:
            continue  # it has no bytes of its own to compare
    return frozenset(found)
