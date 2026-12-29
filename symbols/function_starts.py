"""Find where functions start in a program without symbols, and the registers it never changes.

Nothing here is certain: a start that is missed joins two functions, which costs matches but
rarely gives a wrong one.
"""
from __future__ import annotations

import struct
from bisect import bisect_left
from collections.abc import Iterator
from functools import cache

from arch import get_adapter
from arch.sh_code import CodeText
from arch.sh_insns import NOP, branch_of, pool_load
from arch.sh_values import written
from formats.base import BinaryImage, FormatError, SectionView
from formats.win64_pdata import Win64PeImage
from formats.xenon_pe import XenonImage
from symbols.code_xrefs import function_starts
from symbols.readers.rtti import extract_rtti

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


def win64_gaps(image: Win64PeImage):
    for section in image.sections:
        if section.executable:
            start, stop = section.va, section.va + len(section.data)
            for entry in image.pdata.within(start, stop):
                if start < entry.begin_va:
                    yield section, start, entry.begin_va
                start = entry.end_va
            if start < stop:
                yield section, start, stop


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


@cache
def _sh4_instruction(word: int) -> bool:
    """The SH-4 decoder returns a data directive for an invalid halfword."""
    decoded = get_adapter("sh4_le").disasm(word.to_bytes(2, "little"))
    return bool(decoded) and not decoded[0].mnemonic.startswith(".")


def _sh4_section(text: CodeText) -> set[int]:
    """Rebuild both entrances and alignment from references still decoded as code."""
    reopened: set[int] = set()
    fill: set[int] = set()
    seen = set()
    while True:
        state = frozenset(reopened), frozenset(fill)
        starts, entrances, aligned = _sh4_scan(text, reopened, fill)
        if entrances == reopened and aligned == fill:
            return starts
        if state in seen:
            # A load can turn its only supporting branch into data. Keep just the
            # starts shared by every interpretation in the repeating cycle.
            while (entrances, aligned) != state:
                other, entrances, aligned = _sh4_scan(text, entrances, aligned)
                starts.intersection_update(other)
            return starts
        seen.add(state)
        reopened, fill = entrances, aligned


def _sh4_scan(
    text: CodeText, reopened: set[int], fill: set[int],
) -> tuple[set[int], set[int], set[int]]:
    """Walk forward, marking PC-relative cells before their contents can be read as code."""
    words, base = text.words, text.base
    excluded = bytearray(len(words))  # literal cells and delay slots never become entrances
    skipped = bytearray(len(words))  # tentative gaps and padding may have a back edge
    targets, entries, starts = set(), set(), set()
    incoming = set()
    possible_fill = set()
    short = 2  # distinguish a mov.w cell from a longword or a delay slot

    def reserve(address: int, width: int) -> None:
        place = (address - base) // 2
        end = (address + width - base + 1) // 2
        for at in range(place, min(len(words), end)):
            excluded[at] = short if width == 2 else 1

    def follow_r0(word: int, address: int) -> int | None:
        # Read the cell before discarding the address for a load whose destination is r0.
        if word & 0xF0FF in (0x6000, 0x6001, 0x6002, 0x6004, 0x6005, 0x6006):
            width = 1 << (word & 3)  # mov.b/w/l @r0,Rn or @r0+,Rn
            reserve(address, width)
            if word & 4:
                address += width
        elif word & 0xF0F0 == 0x5000:  # mov.l @(disp,r0),Rn
            reserve(address + 4 * (word & 15), 4)
        elif word & 0xFFF0 in (0x8400, 0x8500):  # mov.b/w @(disp,r0),r0
            width = 2 if word & 0x100 else 1
            reserve(address + width * (word & 15), width)
        return None if written(word) == 0 else address

    def has_flow(at: int) -> bool:
        address = base + 2 * at
        return not excluded[at] and (
            address in incoming or address in targets or branch_of(words[at], address) is not None
        )

    r0 = None  # address from mova, valid only along straight-line code
    boundary = False
    first = None
    index = 0
    while index < len(words):
        pc, word = base + 2 * index, words[index]
        if excluded[index]:
            r0 = None
            boundary = True
            index += 1
            continue
        if boundary:
            # Fill may precede a longword or align a known entry after a short literal.
            if pc not in incoming and pc not in reopened:
                if pc % 4 and index + 1 < len(words):
                    aligns_entry = False
                    # Neither an earlier nor a later reference can align an invalid opcode.
                    if (
                        excluded[index - 1] == short and pc not in targets
                        and _sh4_instruction(words[index + 1])
                    ):
                        aligns_entry = pc + 2 in targets or pc + 2 in incoming
                        if not aligns_entry:
                            possible_fill.add(pc)
                            aligns_entry = pc in fill
                    if excluded[index + 1] or aligns_entry:
                        excluded[index] = 1
                        index += 1
                        continue
                if word == 0 or (word == NOP and pc not in targets):
                    skipped[index] = word == NOP
                    index += 1
                    continue
            # Even after ordinary zero or nop padding, a call or nearby frame
            # can only establish an entry at a decodable instruction.
            boundary = False
            first = None
            if _sh4_instruction(word):
                entries.add(pc)
                if pc not in incoming and pc not in reopened:
                    first = index

        if r0 is not None:
            r0 = follow_r0(word, r0)
        if load := pool_load(word, pc):
            reserve(load.address, load.width or 4)
            if load.kind == "mova":
                r0 = load.address
            if load.kind == "mov.l":
                value = text.read(load.address, 4)
                if value is not None and base <= value < text.end and not value % 2:
                    targets.add(value)

        if branch := branch_of(word, pc):
            # The slot runs with the pre-transfer registers, even on a return.
            if branch.delayed and index + 1 < len(words):
                if r0 is not None and not excluded[index + 1]:
                    follow_r0(words[index + 1], r0)
                excluded[index + 1] = 1
            r0 = None
            if branch.target is not None and base <= branch.target < text.end:
                if branch.is_call:
                    targets.add(branch.target)
                else:
                    incoming.add(branch.target)
            if not branch.falls_through:
                boundary = True
            first = None
            index += 2 if branch.delayed else 1
            if branch.kind == "bra" and branch.target is not None and pc + 4 < branch.target < text.end:
                # A forward jump can span other blocks or even whole functions. Skip only a
                # straight-line gap without another entrance. Leave pools out of this check too.
                stop = (branch.target - base) // 2
                if not any(map(has_flow, range(index, stop))):
                    # A back edge can enter partway through. Leave the dead prefix alone.
                    stop = next((i for i in range(index, stop) if base + 2 * i in reopened), stop)
                    skipped[index:stop] = b"\x01" * (stop - index)
                    index = stop
            continue

        if first is not None and index - first < 10 and _sh4_saves(word):
            if index + 1 < len(words) and not excluded[index + 1] and _sh4_frame(words[index + 1]):
                starts.add(base + 2 * first)
            first = None
        index += 1

    references = targets | incoming
    # A call can name what looked like the delay slot of a branch in the fill.
    aligned = {pc for pc in possible_fill if pc not in references and pc + 2 in references}
    entrances = set()
    for target in references:
        index = (target - base) // 2
        if excluded[index]:
            continue
        if skipped[index]:
            entrances.add(target)
            continue
        if target in reopened:
            entrances.add(target)
        if target in targets and (index == 0 or target in entries or _sh4_frame(words[index])):
            starts.add(target)
    return starts, entrances, aligned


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

    if isinstance(image, Win64PeImage):
        found = set(image.pdata.begins)
        targets = sorted(function_starts(image))
        for section, start, end in win64_gaps(image):
            data = section.data[start - section.va:end - section.va]
            leaf = data.lstrip(b"\xcc\x90")
            if leaf:
                found.add(end - len(leaf))
            found.update(targets[bisect_left(targets, start):bisect_left(targets, end)])
            for pos in range(-start % 16 or 16, len(data), 16):
                if data[pos - 1] in _X86_PADDING and data[pos] not in _X86_PADDING:
                    found.add(start + pos)
        return found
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
