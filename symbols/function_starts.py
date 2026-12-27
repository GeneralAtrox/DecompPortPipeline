"""Find where functions start in a program without symbols, and the registers it never changes.

Nothing here is certain: a start that is missed joins two functions, which costs matches but
rarely gives a wrong one.
"""
from __future__ import annotations

import struct
from bisect import bisect_left
from collections.abc import Iterator

from arch.sh_code import CodeText
from arch.sh_insns import NOP, branch_of, pool_load
from formats.base import BinaryImage, FormatError, SectionView
from formats.xenon_pe import XenonImage
from symbols.code_xrefs import function_starts
from symbols.rtti import extract_rtti

_PPC_BLR = 0x4E800020
SH4_ARCHES = ("sh4_le", "sh4")  # the first is the name of the adapter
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


def _sh4_frame(word: int) -> bool:
    return _sh4_saves(word) or word >> 8 == 0x7F  # add #imm,r15


def _sh4_section(text: CodeText) -> set[int]:
    """Walk forward from the section start, resuming after returns and pools for unnamed functions.

    All PC-relative loads point forward. Mark their data before reaching it, so a constant cannot
    invent a further load, branch, return or save. Check even backward references against the same
    map. A bra over a pool resumes the current function after its delay slot and the data.
    """
    words, base = text.words, text.base
    excluded = bytearray(len(words))
    targets, entries, starts = set(), set(), set()
    incoming = set()

    def has_flow(at: int) -> bool:
        address = base + 2 * at
        return not excluded[at] and (
            address in incoming or address in targets or branch_of(words[at], address) is not None
        )

    boundary = False
    first = None
    index = 0
    while index < len(words):
        pc, word = base + 2 * index, words[index]
        if excluded[index]:
            boundary = True
            index += 1
            continue
        if boundary:
            # At most one otherwise unused halfword aligns a longword. Its fill need not be zero.
            if pc % 4 and index + 1 < len(words) and excluded[index + 1] and pc not in incoming:
                excluded[index] = 1
                index += 1
                continue
            if word in (0, NOP) and pc not in incoming:
                index += 1
                continue
            first = index if pc not in incoming else None
            boundary = False
            entries.add(pc)

        if load := pool_load(word, pc):
            # mova forms an address without reading it. Reserve its aligned four-byte cell here.
            place = (load.address - base) // 2
            for at in range(place, min(len(words), place + (load.width or 4) // 2)):
                excluded[at] = 1
            if load.kind == "mov.l":
                value = text.read(load.address, 4)
                if value is not None and base <= value < text.end and not value % 2:
                    targets.add(value)

        if branch := branch_of(word, pc):
            if branch.target is not None and base <= branch.target < text.end:
                if branch.is_call:
                    targets.add(branch.target)
                elif branch.target > pc:
                    incoming.add(branch.target)
            if not branch.falls_through:
                boundary = True
            first = None
            # Neither a function entry nor a PC-relative load or branch belongs in a delay slot.
            if branch.delayed and index + 1 < len(words):
                excluded[index + 1] = 1
            index += 2 if branch.delayed else 1
            if branch.kind == "bra" and branch.target is not None and pc + 4 < branch.target < text.end:
                # A forward jump can span other blocks or even whole functions. Skip only a
                # straight-line gap without another entrance. Leave pools out of this check too.
                stop = (branch.target - base) // 2
                if not any(map(has_flow, range(index, stop))):
                    excluded[index:stop] = b"\x01" * (stop - index)
                    index = stop
            continue

        if first is not None and index - first < 10 and _sh4_saves(word):
            if index + 1 < len(words) and not excluded[index + 1] and _sh4_frame(words[index + 1]):
                starts.add(base + 2 * first)
            first = None
        index += 1

    for target in targets:
        index = (target - base) // 2
        if not excluded[index] and (index == 0 or target in entries or _sh4_frame(words[index])):
            starts.add(target)
    return starts


def _sh4_starts(image: BinaryImage) -> set[int]:
    found = set()
    for section in image.sections:
        if section.executable:
            found.update(_sh4_section(CodeText(section.data, section.va, "<")))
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
