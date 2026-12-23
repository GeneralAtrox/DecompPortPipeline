"""Where code takes an address, and where functions begin, found without a disassembler."""
from __future__ import annotations

import re
import struct

from formats.base import BinaryImage

_LEA_64 = re.compile(rb"\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")  # lea reg,[rip+disp32]
_PROLOGUE_32 = re.compile(rb"\x55\x8b\xec")  # push ebp; mov ebp,esp


def function_starts(image: BinaryImage) -> list[int]:
    """Addresses of function symbols and, on x86, of call targets and frame prologues."""
    found = {s.va for s in image.symbols if s.is_function and s.section is not None}
    code = [s for s in image.sections if s.executable]
    if image.arch.startswith("x86"):
        for section in code:
            data = section.data
            at = data.find(0xE8)
            while 0 <= at <= len(data) - 5:
                target = section.va + at + 5 + struct.unpack_from("<i", data, at + 1)[0]
                offset = target - section.va
                # a real callee starts after padding or a return
                if 0 < offset < len(data) and data[offset - 1] in (0xCC, 0xC3, 0x90):
                    found.add(target)
                at = data.find(0xE8, at + 1)
            found.update(section.va + m.start() for m in _PROLOGUE_32.finditer(data))
    if image.entry_point is not None:
        found.add(image.entry_point)
    return sorted(found)


def _absolute_32(data: bytes, va: int, order: str, targets: set[int]):
    """x86 takes an address as four bytes anywhere in an instruction."""
    for shift in range(4):
        usable = (len(data) - shift) // 4 * 4
        words = struct.iter_unpack(order + "I", data[shift : shift + usable])
        for index, (value,) in enumerate(words):
            if value in targets:
                yield va + shift + 4 * index, value


def _relative_64(data: bytes, va: int, targets: set[int]):
    for match in _LEA_64.finditer(data):
        if match.end() + 4 <= len(data):
            displacement = struct.unpack_from("<i", data, match.end())[0]
            target = va + match.end() + 4 + displacement
            if target in targets:
                yield va + match.start(), target


def _pairs(data: bytes, va: int, order: str, targets: set[int], mips: bool):
    """A high half loaded into a register, then the low half added: `lis`/`addi`, `lui`/`addiu`."""
    high: dict[int, int] = {}
    usable = len(data) // 4 * 4
    for index, (word,) in enumerate(struct.iter_unpack(order + "I", data[:usable])):
        opcode, first, second, low = word >> 26, word >> 21 & 31, word >> 16 & 31, word & 0xFFFF
        signed = low - 0x10000 if low & 0x8000 else low
        if mips and opcode == 0x0F:  # lui rt
            high[second] = low << 16
            continue
        if not mips and opcode == 15 and second == 0:  # lis rD
            high[first] = low << 16
            continue
        if mips and opcode in (9, 13) and second in high:  # addiu rt, ori rt
            source, destination = second, first
            value = high[second] + signed if opcode == 9 else high[second] | low
        elif not mips and opcode == 14 and second in high:  # addi rD,rA
            source, destination = second, first
            value = high[second] + signed
        elif not mips and opcode == 24 and first in high:  # ori rA,rS
            source, destination = first, second
            value = high[first] | low
        else:
            continue
        value &= 0xFFFFFFFF
        if value in targets:
            yield va + 4 * index, value
        if destination != source:
            high.pop(destination, None)


def code_references(image: BinaryImage, targets: set[int]) -> list[tuple[int, int]]:
    """(address of the reference, target) for every use of one of `targets` in code."""
    if not targets:
        return []
    order = "<" if image.endianness == "little" else ">"
    found: list[tuple[int, int]] = []
    for section in image.sections:
        if not section.executable:
            continue
        data, va = section.data, section.va
        if image.arch == "x86_64":
            found += _relative_64(data, va, targets)
        elif image.arch.startswith(("ppc", "mips")):
            found += _pairs(data, va, order, targets, image.arch.startswith("mips"))
        else:
            found += _absolute_32(data, va, order, targets)
    return sorted(found)
