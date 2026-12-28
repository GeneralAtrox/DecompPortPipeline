"""Takes out the jump table of an incremental link, which debug builds are made with.

The linker puts one `jmp function` for each function at the start of the code, and every call and
vtable leads there. Nothing could be told of a caller or a vtable while that stands between them.
"""
from __future__ import annotations

import dataclasses
import re
import struct
from collections.abc import Mapping

from formats.base import BinaryImage, SectionView

_MIN_JUMPS = 4
_JUMP = 0xE9
_SIZE = 5


def link_thunks(image: BinaryImage) -> dict[int, int]:
    """Each jump of the table with the function that it leads to; empty for a normal link. A program
    can have code in several sections, and the table of one leads to functions in all of them."""
    code = [section for section in image.sections if section.executable]
    found: dict[int, int] = {}
    for section in code:
        data, table = section.data, {}
        first = at = len(data) - len(data.lstrip(b"\xcc"))
        while at + _SIZE <= len(data) and data[at] == _JUMP:
            target = section.va + at + _SIZE + struct.unpack_from("<i", data, at + 1)[0]
            if not any(one.va <= target < one.va + len(one.data) for one in code):
                break
            table[section.va + at] = target
            at += _SIZE
        own = range(section.va + first, section.va + at)
        if len(table) >= _MIN_JUMPS and not any(target in own for target in table.values()):
            found |= table
    ends = {va: _end_of(va, found) for va in found}
    return {va: end for va, end in ends.items() if end not in found}  # others go round in a circle


def _end_of(va: int, thunks: Mapping[int, int]) -> int:
    """Where a jump leads in the end: the table of another section may lie between."""
    seen = {va}
    while (target := thunks.get(va)) is not None and target not in seen:
        seen.add(target)
        va = target
    return va


def _pointers(data: bytes, thunks: Mapping[int, int], step: int) -> list[tuple[int, int]]:
    """Where a dword is the address of a jump, by offset, and where that leads."""
    found = []
    for start in range(0, 4, step):
        words = struct.iter_unpack("<I", data[start : start + (len(data) - start & ~3)])
        found += [(start + 4 * n, thunks[va]) for n, (va,) in enumerate(words) if va in thunks]
    return sorted(found)


def _without(section: SectionView, thunks: Mapping[int, int]) -> SectionView:
    data, end = bytearray(section.data), 0
    # In tables they are aligned, in code they are anywhere.
    for at, target in _pointers(section.data, thunks, 1 if section.executable else 4):
        if at >= end:
            struct.pack_into("<I", data, at, target)
            end = at + 4
    if section.executable:
        for found in re.finditer(rb"[\xe8\xe9]", section.data[: len(data) - 4]):
            at = found.start()
            end = section.va + at + _SIZE
            target = end + struct.unpack_from("<i", section.data, at + 1)[0]
            if target in thunks:
                struct.pack_into("<i", data, at + 1, thunks[target] - end)
        for va in thunks:
            if section.va <= va < section.va + len(data):
                data[va - section.va : va - section.va + _SIZE] = b"\xcc" * _SIZE
    return dataclasses.replace(section, data=bytes(data))


def without_link_thunks(image: BinaryImage) -> BinaryImage:
    """The program with every call and pointer leading to the function itself."""
    thunks = link_thunks(image)
    if not thunks:
        return image
    return dataclasses.replace(
        image, sections=tuple(_without(section, thunks) for section in image.sections),
        entry_point=thunks.get(image.entry_point, image.entry_point),
    )  # fmt: skip
