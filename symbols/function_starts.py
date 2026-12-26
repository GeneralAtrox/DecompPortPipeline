"""Find where functions start in a program without symbols, and the registers it never changes.

Nothing here is certain: a start that is missed joins two functions, which costs matches but
rarely gives a wrong one.
"""
from __future__ import annotations

import struct
from bisect import bisect_left
from collections.abc import Iterator

from formats.base import BinaryImage, FormatError, SectionView
from formats.xenon_pe import XenonImage
from symbols.code_xrefs import function_starts
from symbols.rtti import extract_rtti

_PPC_BLR = 0x4E800020
SH4_ARCHES = ("sh4_le", "sh4")  # the first is the name of the adapter
_SH4_RTS, _SH4_NOP = 0x000B, 0x0009
_X86_PADDING = (0xCC, 0x90)


def adapter_arch(arch: str) -> str:
    """The name that `arch` has the processor under. Projects also say `sh4`."""
    return SH4_ARCHES[0] if arch in SH4_ARCHES else arch


def flat_image(data: bytes, va: int, arch: str, build_id: str) -> BinaryImage:
    """A program that is stored as it lies in memory, such as the Dreamcast's 1ST_READ.BIN."""
    arch = adapter_arch(arch)
    section = SectionView(1, "image", va, len(data), 0, data, executable=True)
    order = "little" if arch in (SH4_ARCHES[0], "x86_32") else "big"
    return BinaryImage("flat", arch, order, (section,), va, build_id=build_id)


def _words(section: SectionView, code: str) -> list[int]:
    size = struct.calcsize(code)
    data = section.data[: len(section.data) // size * size]
    return [word for (word,) in struct.iter_unpack(code, data)]


def ppc_gaps(image: BinaryImage) -> Iterator[tuple[SectionView, int, int]]:
    """Code outside unwind records and the two-word headers of exception handlers."""
    for section in image.sections:
        if not section.executable:
            continue
        start, end = section.va, section.va + section.size
        if isinstance(image, XenonImage):
            for entry in image.pdata.within(start, end):
                stop = entry.begin_va - (8 if entry.exception_flag else 0)
                if start < stop:
                    yield section, start, stop
                start = entry.end_va
        if start < end:
            yield section, start, end


def _ppc_starts(image: BinaryImage) -> set[int]:
    """Targets of bl, and what follows a blr, only in potential leaf code on Xenon."""
    found, calls = set(), set()
    xenon = isinstance(image, XenonImage) and bool(image.pdata)
    gaps = list(ppc_gaps(image))
    for section, start, end in gaps:
        ended = True
        data = memoryview(section.data)[start - section.va : end - section.va]
        words = struct.iter_unpack(">I", data[:len(data) // 4 * 4])
        for index, (word,) in enumerate(words):
            at = start + 4 * index
            if ended:
                if not word or (xenon and word == 0x60000000):
                    continue
                found.add(at)
            ended = word == _PPC_BLR
            if word >> 26 == 18 and word & 3 == 1:
                offset = word & 0x03FFFFFC
                calls.add(at + offset - ((offset & 0x02000000) << 1))
    if not xenon:
        return found | calls
    targets = sorted(calls)
    for _, start, end in gaps:
        found.update(targets[bisect_left(targets, start):bisect_left(targets, end)])
    return found.union(image.pdata.begins)


def _sh4_saves(word: int) -> bool:
    """mov.l Rn,@-r15; sts.l pr,@-r15; sts.l macl,@-r15"""
    return word & 0xFF0F == 0x2F06 or word in (0x4F22, 0x4F12)


def _constants(code: list[int]) -> set[int]:
    """Indexes of the words that the code around them loads, so they are not code themselves."""
    found = set()
    for index, word in enumerate(code):
        if word >> 12 == 0xD:  # mov.l @(disp,pc),Rn
            place = (index & ~1) + 2 + 2 * (word & 0xFF)
            found |= {place, place + 1}
        elif word >> 12 == 9:  # mov.w @(disp,pc),Rn
            found.add(index + 2 + (word & 0xFF))
    return found


def _first_of(code: list[int], constants: set[int], index: int) -> int | None:
    """The start of the function whose first saves are at `index`. A few instructions can come
    before the saves; before those, another function ends."""
    for first in range(index, max(2, index - 10), -1):
        if first - 1 in constants or code[first - 2] == _SH4_RTS:
            last = first
            while last > 2 and (last - 1 in constants or code[last - 1] == 0):
                last -= 1
            for at in (last - 2, last - 3):
                distance = code[at] & 0xFFF
                if code[at] >> 12 == 0xA and at + 2 + distance - (distance >> 11 << 12) == first:
                    return None  # the function branches around constants in its middle
            while first < index and code[first] in (0, _SH4_NOP):
                first += 1
            return first
    return None


def _sh4_starts(image: BinaryImage) -> set[int]:
    """What looks like the start of a function, and is referred to or follows another one."""
    found = set()
    for section in image.sections:
        if not section.executable:
            continue
        code, base = _words(section, "<H"), section.va
        constants = _constants(code)

        def is_start(va: int) -> bool:
            index = (va - base) // 2
            if va & 1 or not 3 <= index < len(code):
                return va == base
            word = code[index]
            saves = _sh4_saves(word) or word >> 8 == 0x7F
            before = code[index - 3 : index]
            returned = before[-2] == _SH4_RTS  # with its delay slot, and perhaps padding
            return saves or returned or before[0] == _SH4_RTS and before[-1] == _SH4_NOP

        for index, word in enumerate(code):
            if _sh4_saves(word) and 3 <= index < len(code) - 1:
                after = _sh4_saves(code[index + 1]) or code[index + 1] >> 8 == 0x7F
                if after and not _sh4_saves(code[index - 1]):
                    first = _first_of(code, constants, index)
                    if first is not None:
                        found.add(base + 2 * first)
            if word >> 12 == 0xD:  # mov.l @(disp,pc),Rn: the constant may be a function
                place = (index & ~1) + 2 + 2 * (word & 0xFF)
                if place + 1 < len(code):
                    value = code[place] | code[place + 1] << 16
                    if base <= value < base + section.size and is_start(value):
                        found.add(value)
            elif word >> 12 == 0xB:
                offset = word & 0xFFF
                place = index + 2 + offset - ((offset & 0x800) << 1)
                if 0 <= place < len(code) and is_start(base + 2 * place):
                    found.add(base + 2 * place)
    return found


def _x86_starts(image: BinaryImage) -> set[int]:
    """Frame prologues and call targets miss most functions of an optimised program. So also take
    vtable slots, call targets on a 16-byte boundary, and whatever follows padding there."""
    code = [section for section in image.sections if section.executable]

    def in_code(va: int) -> bool:
        return any(s.va <= va < s.va + len(s.data) for s in code)

    found = set(function_starts(image))
    found.update(
        slot for table in extract_rtti(image).vtables for slot in table.slots if in_code(slot)
    )
    for section in code:
        data, base = section.data, section.va
        at = data.find(0xE8)
        while 0 <= at <= len(data) - 5:
            target = base + at + 5 + struct.unpack_from("<i", data, at + 1)[0]
            if target % 16 == 0 and in_code(target):
                found.add(target)
            at = data.find(0xE8, at + 1)
        for offset in range(-base % 16 or 16, len(data), 16):
            if data[offset - 1] in _X86_PADDING and data[offset] not in _X86_PADDING:
                found.add(base + offset)
    return found


def find_starts(image: BinaryImage) -> set[int]:
    if image.arch.startswith("x86"):
        return _x86_starts(image)
    if image.arch in SH4_ARCHES:
        return _sh4_starts(image)
    if image.arch.startswith("ppc"):
        return _ppc_starts(image)
    raise FormatError(f"no way to find functions in {image.arch} code")


def fixed_registers(image: BinaryImage) -> dict[int, int]:
    """r2 and r13 of a GameCube or Wii program. The start-up code sets one right after the other;
    code that uses r2 for something else does not touch r13."""
    for section in image.sections:
        if not section.executable:
            continue
        words = _words(section, ">I")
        for index in range(len(words) - 3):
            small = _constant(words[index], words[index + 1], 2)
            other = _constant(words[index + 2], words[index + 3], 13)
            if small is not None and other is not None:
                return {2: small, 13: other}
    return {}


def _constant(high: int, low: int, register: int) -> int | None:
    """The value that `lis` and `ori` or `addi` put into the register."""
    if high >> 16 != 15 << 10 | register << 5:
        return None
    value, addend = (high & 0xFFFF) << 16, low & 0xFFFF
    if low >> 16 == 24 << 10 | register << 5 | register:
        return value | addend
    if low >> 16 == 14 << 10 | register << 5 | register:
        return value + addend - ((addend & 0x8000) << 1)
    return None
