"""Address decoding helpers for linked images without relocation tables.

Small-data base discovery (PowerPC r2/r13 startup `lis` + `addi`/`ori` pairs) and 32-bit
split high/low relocation half joining (`@ha`/`@h` paired with `@l`).
"""
from __future__ import annotations

import struct
from collections.abc import Collection, Mapping

from arch import mips
from core.schema import RelocSite
from formats import BinaryImage
from matching.ppc_flow import written

SMALL_DATA_KIND = "R_PPC_EMB_SDA21"
SMALL_DATA_REGISTERS = (2, 13)  # .sdata2 and .sdata
HIGH_HALF = {"R_PPC_ADDR16_HA": 0x8000, "R_PPC_ADDR16_HI": 0}  # what is added before the shift
_START_UP_BYTES = 32


def gp_evidence(image: BinaryImage, symbols, gp_base: int | None) -> int | None:
    if image.arch not in (*mips.PROFILES, mips.BIG):
        return None
    anchors = {s.va for s in image.symbols if s.name == "_gp"
               and (s.section_index is not None or s.storage_class == "absolute")}
    anchors.update(symbols.get("_gp", ()))
    if gp_base is not None:
        anchors.add(gp_base)
    if initial := getattr(image, "gp0", 0):
        anchors.add(initial)
    return mips.gp_evidence(anchors)


def small_data_register(code: bytes, offset: int) -> int:
    """rA of the instruction word at `offset`."""
    return code[(offset & ~3) + 1] & 31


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


def small_data_bases(
    image: BinaryImage, symbols: Mapping[str, Collection[int]] | None = None
) -> dict[int, int]:
    """Resolve r2 and r13 from startup code and linker symbols, omitting conflicting bases.

    Start-up code loads the two together. Elsewhere r2 may be an ordinary register.
    """
    r2, r13 = (_register_loads(image, register) for register in SMALL_DATA_REGISTERS)
    pairs = {
        (value2, value13)
        for at13, value13 in r13.items()
        for at2, value2 in r2.items()
        if abs(at13 - at2) <= _START_UP_BYTES
    }
    # An anchor can supply missing evidence, but cannot erase a disagreement.
    evidence = {2: {a for a, _ in pairs}, 13: {b for _, b in pairs} or set(r13.values())}
    bases = {}
    for reg, name in ((2, "_SDA2_BASE_"), (13, "_SDA_BASE_")):
        values = evidence[reg]
        values.update((symbols or {}).get(name, ()))
        if len(values) == 1:
            value = next(iter(values))
            if 0 <= value <= 0xFFFFFFFF:
                bases[reg] = value
    return bases


def _barrier(word: int) -> bool:
    """A straight-line register proof cannot cross a transfer of control or a barrier."""
    opcode, extended = word >> 26, word >> 1 & 0x3FF
    if opcode == 19:
        return extended in (16, 50, 150, 528)  # bclr, rfi, isync, bcctr
    if opcode == 31:
        return extended in (4, 598, 854)  # tw, sync, eieio
    return opcode in (3, 16, 17, 18)  # twi, bc, sc, b


def join_halves(code: bytes, halves: list[tuple[RelocSite, int]]) -> dict[int, int]:
    """Join a low field only while its input still holds the corresponding high."""
    found, highs = {}, {}
    cursor = 0
    for site, word in sorted(halves, key=lambda item: item[0].offset):
        at = site.offset & ~3
        while highs and cursor < at:
            previous, = struct.unpack_from(">I", code, cursor)
            if _barrier(previous):
                highs.clear()
            elif previous != 0x60000000:  # nop is ori r0, r0, 0
                for register in written(previous):
                    highs.pop(register, None)
            cursor += 4
        # A low may itself overwrite its input. Apply its writes before the next use.
        cursor = at
        rd, ra, immediate = word >> 21 & 31, word >> 16 & 31, word & 0xFFFF
        if site.kind in HIGH_HALF:
            highs[rd] = site, immediate
            cursor += 4
            continue
        # ori reads rS (where addi encodes rD). D-form rA=0 means a literal zero.
        logical = word >> 26 == 24
        register = rd if logical else ra
        if (not logical and not ra) or register not in highs:
            continue
        high_site, high = highs[register]
        if high_site.target_name != site.target_name:
            continue
        address = (high << 16) + (immediate if logical else signed16(immediate)) & 0xFFFFFFFF
        upper = address - site.addend + high_site.addend & 0xFFFFFFFF
        if (upper + HIGH_HALF[high_site.kind]) >> 16 & 0xFFFF == high:
            found[high_site.offset] = upper
            found[site.offset] = address
    return found
