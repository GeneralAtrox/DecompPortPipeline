"""Address decoding helpers for linked images without relocation tables.

Small-data base discovery (PowerPC r2/r13 startup `lis` + `addi`/`ori` pairs) and 32-bit
split high/low relocation half joining (`@ha`/`@h` paired with `@l`).
"""
from __future__ import annotations

import struct

from core.schema import RelocSite
from formats import BinaryImage

SMALL_DATA_REGISTERS = (2, 13)  # .sdata2 and .sdata
HIGH_HALF = {"R_PPC_ADDR16_HA": 0x8000, "R_PPC_ADDR16_HI": 0}  # what is added before the shift
_START_UP_BYTES = 32


def signed16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def _register_loads(image: BinaryImage, register: int) -> dict[int, int]:
    """{address: value} of each `lis rN` directly followed by `addi rN, rN` or `ori rN, rN`."""
    lis = struct.pack(">H", 15 << 10 | register << 5)
    lows = {opcode << 10 | register << 5 | register: opcode for opcode in (14, 24)}
    found = {}
    for section in image.sections:
        at = section.data.find(lis) if section.executable else -1
        while at >= 0:
            if at % 4 == 0 and at + 8 <= len(section.data):
                high, following, low = struct.unpack_from(">3H", section.data, at + 2)
                if following in lows:
                    low = signed16(low) if lows[following] == 14 else low
                    found[section.va + at] = (high << 16) + low & 0xFFFFFFFF
            at = section.data.find(lis, at + 1)
    return found


def small_data_bases(image: BinaryImage) -> dict[int, int]:
    """The addresses that start-up code puts in r2 and r13, left out where that is not certain.

    Start-up code loads the two together. Elsewhere r2 may be an ordinary register.
    """
    r2, r13 = (_register_loads(image, register) for register in SMALL_DATA_REGISTERS)
    pairs = {
        (value2, value13)
        for at13, value13 in r13.items()
        for at2, value2 in r2.items()
        if abs(at13 - at2) <= _START_UP_BYTES
    }
    if len(pairs) == 1:
        return dict(zip(SMALL_DATA_REGISTERS, pairs.pop()))
    return {13: value for value in set(r13.values())} if len(set(r13.values())) == 1 else {}


def join_halves(
    highs: list[tuple[RelocSite, int]], lows: list[tuple[RelocSite, int]]
) -> dict[int, int]:
    """Addresses of one symbol that instructions load in two halves.

    Each low half is joined to the closest high half before it. A high half is accepted only if
    it fits the address found that way. Only 32-bit code does this.
    """
    found, bases = {}, set()
    for site, low in lows:
        before = [item for item in highs if item[0].offset < site.offset]
        high_site, high = before[-1] if before else highs[0]
        address = (high << 16) + (signed16(low) if HIGH_HALF[high_site.kind] else low) & 0xFFFFFFFF
        found[site.offset] = address
        bases.add(address - site.addend & 0xFFFFFFFF)
    for site, high in highs:
        for base in bases:
            if (base + site.addend + HIGH_HALF[site.kind]) >> 16 & 0xFFFF == high:
                found[site.offset] = base + site.addend & 0xFFFFFFFF
    return found
