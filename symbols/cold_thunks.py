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
    """Each jump of the table with the function that it leads to; empty for a normal link."""
    found: dict[int, int] = {}
    for section in image.sections:
        if not section.executable:
            continue
        data = section.data
        first = at = len(data) - len(data.lstrip(b"\xcc"))
        while at + _SIZE <= len(data) and data[at] == _JUMP:
            target = section.va + at + _SIZE + struct.unpack_from("<i", data, at + 1)[0]
            found[section.va + at] = target
            at += _SIZE
        low, high = section.va + first, section.va + at
        table = {va: to for va, to in found.items() if low <= va < high}
        is_table = len(table) >= _MIN_JUMPS and all(
            high <= to < section.va + len(data) for to in table.values()
        )
        if not is_table:
            for va in table:
                del found[va]
    return found


def _pattern(values: Mapping[int, int]) -> re.Pattern[bytes]:
    return re.compile(b"|".join(re.escape(struct.pack("<I", va)) for va in values), re.DOTALL)


def _without(section: SectionView, thunks: Mapping[int, int]) -> SectionView:
    data = bytearray(section.data)
    for found in _pattern(thunks).finditer(section.data):  # pointers, in tables and in code
        if section.executable or (section.va + found.start()) % 4 == 0:
            va = struct.unpack("<I", found[0])[0]
            struct.pack_into("<I", data, found.start(), thunks[va])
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
        image, sections=tuple(_without(section, thunks) for section in image.sections)
    )
