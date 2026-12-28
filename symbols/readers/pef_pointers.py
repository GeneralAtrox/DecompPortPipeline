"""The pointers of a Mac program, as the Mac's loader would fill them in.

A PEF file holds each pointer as an offset, and a small program of relocation instructions says
which section to add. A function's address is that of its transition vector: the code's address,
then the table of contents. In the image made here such a pointer leads straight to the code, so
that vtables read like those of other systems.
"""
from __future__ import annotations

import dataclasses
import struct

from formats.apple_pef import PefContainer, read_pef
from formats.base import BinaryImage, FormatError, SectionView

_MAX_WORDS = 1 << 24
_WORD = struct.Struct(">I")


class _Relocator:
    """Runs the instructions of one section."""

    def __init__(self, content: bytearray, bases: dict[int, int]) -> None:
        self.content, self.bases = content, bases
        self.at = 0
        self.code, self.data = bases.get(0, 0), bases.get(1, 0)
        self.vectors: set[int] = set()  # offsets of transition vectors
        self.pointers: set[int] = set()

    def _add(self, count: int, base: int) -> None:
        end = self.at + 4 * count
        if end > len(self.content):
            raise FormatError(f"PEF relocates {count} words at {self.at:#x}, past the section")
        for place in range(self.at, end, 4):  # 68k structures put pointers at odd words too
            value = _WORD.unpack_from(self.content, place)[0] + base
            _WORD.pack_into(self.content, place, value & 0xFFFFFFFF)
            self.pointers.add(place)
        self.at = end

    def run(self, code: tuple[int, ...]) -> None:
        position = budget = 0
        repeats: dict[int, int] = {}
        while position < len(code):
            budget += 1
            if budget > _MAX_WORDS:
                raise FormatError("PEF relocation instructions do not end")
            word = code[position]
            if word >> 14 == 0:  # skip some words, then relocate a run by the data section
                self.at += 4 * (word >> 6 & 0xFF)
                self._add(word & 0x3F, self.data)
            elif word >> 13 == 2:
                self._run_group(word >> 9 & 15, (word & 0x1FF) + 1)
            elif word >> 13 == 3:
                self._by_index(word >> 9 & 15, word & 0x1FF)
            elif word >> 12 == 8:
                self.at += (word & 0xFFF) + 1
            elif word >> 12 == 9 or word >> 10 == 0x2C:
                small = word >> 12 == 9
                back = (word >> 8 & 15 if small else word >> 6 & 15) + 1
                count = (word & 0xFF) + 1 if small else (word & 0x3F) << 16 | _next(code, position)
                left = repeats.pop(position, count)
                if left:
                    repeats[position] = left - 1
                    position -= back
                    if position < 0:
                        raise FormatError("a PEF relocation repeats what is before the first")
                    continue
                position += not small
            elif word >> 10 in (0x28, 0x29, 0x2D):
                low = _next(code, position)
                if word >> 10 == 0x28:
                    self.at = (word & 0x3FF) << 16 | low
                elif word >> 10 == 0x29:
                    self.at += 4  # an import, which has no address here
                else:
                    self._set_or_add(word >> 6 & 15, (word & 0x3F) << 16 | low)
                position += 1
            else:
                raise FormatError(f"unknown PEF relocation instruction {word:#06x}")
            position += 1

    def _run_group(self, kind: int, count: int) -> None:
        if kind == 0:
            self._add(count, self.code)
        elif kind == 1:
            self._add(count, self.data)
        elif kind in (2, 3):
            for _ in range(count):
                self.vectors.add(self.at)
                self._add(1, self.code)
                self._add(1, self.data)
                self.at += 4 if kind == 2 else 0
        elif kind == 4:
            for _ in range(count):
                self._add(1, self.data)
                self.at += 4
        elif kind == 5:
            self.at += 4 * count
        else:
            raise FormatError(f"unknown PEF relocation run {kind}")

    def _by_index(self, kind: int, index: int) -> None:
        if kind == 0:
            self.at += 4
        elif kind <= 3:
            self._set_or_add({1: 1, 2: 2, 3: 0}[kind], index)
        else:
            raise FormatError(f"unknown PEF relocation {kind} by index")

    def _set_or_add(self, kind: int, section: int) -> None:
        if section not in self.bases or kind > 2:
            raise FormatError(f"a PEF relocation names section {section}, which is not loaded")
        if kind == 0:
            self._add(1, self.bases[section])
        elif kind == 1:
            self.code = self.bases[section]
        else:
            self.data = self.bases[section]


def _next(code: tuple[int, ...], position: int) -> int:
    if position + 1 >= len(code):
        raise FormatError("a PEF relocation instruction is cut short")
    return code[position + 1]


def _instructions(data: bytes, container: PefContainer, first: int, count: int) -> tuple[int, ...]:
    loader = next(s for s in container.sections if s.kind == 4)
    (start,) = struct.unpack_from(">I", data, loader.container_offset + 36)
    return struct.unpack_from(f">{count}H", data, loader.container_offset + start + first)


def resolve_pointers(data: bytes, image: BinaryImage) -> tuple[BinaryImage, int | None]:
    """The image with its pointers filled in, and the address of its table of contents. `data` is
    the file that `image` was read from."""
    container = read_pef(data)
    if container.loader is None:
        return image, None
    bases = {section.index: section.va for section in image.sections}
    views: dict[int, SectionView] = {section.index: section for section in image.sections}
    vectors: dict[int, int] = {}
    relocated: dict[int, _Relocator] = {}
    toc = None
    for header in container.loader.relocations:
        view = views.get(header.section_index)
        if view is None or view.size > 4 * _MAX_WORDS:
            continue
        runner = _Relocator(bytearray(view.data.ljust(view.size, b"\0")), bases)
        runner.run(_instructions(data, container, header.first_offset, header.instruction_count))
        relocated[view.index] = runner
        for offset in runner.vectors:
            code, own_toc = struct.unpack_from(">II", runner.content, offset)
            vectors[view.va + offset] = code
            toc = toc or own_toc
    for index, runner in relocated.items():
        for offset in runner.pointers:
            code = vectors.get(_WORD.unpack_from(runner.content, offset)[0])
            if code is not None:
                _WORD.pack_into(runner.content, offset, code)
        views[index] = dataclasses.replace(views[index], data=bytes(runner.content), bss=False)
    sections = tuple(views[section.index] for section in image.sections)
    return dataclasses.replace(image, sections=sections), toc
