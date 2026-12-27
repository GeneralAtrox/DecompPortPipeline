"""Addends that SHT_REL relocations keep inside the field they relocate."""
from __future__ import annotations

import struct
from typing import Sequence

from arch.arm import thumb_distance
from formats.base import FormatError

_I386_WIDTHS = {
    "R_386_8": 1, "R_386_PC8": 1, "R_386_16": 2, "R_386_PC16": 2,
}  # fmt: skip
_MIPS_LOW16 = frozenset(
    "R_MIPS_16 R_MIPS_LO16 R_MIPS_GPREL16 R_MIPS_LITERAL R_MIPS_CALL16 R_MIPS_GOT_DISP "
    "R_MIPS_GOT_PAGE R_MIPS_GOT_OFST".split()
)
_MIPS_HIGH16 = frozenset({"R_MIPS_HI16", "R_MIPS_GOT16"})  # completed by the next LO16
_ARM_WORDS = frozenset(
    "R_ARM_ABS32 R_ARM_REL32 R_ARM_TARGET1 R_ARM_TARGET2 R_ARM_GLOB_DAT R_ARM_JUMP_SLOT "
    "R_ARM_RELATIVE R_ARM_GOTOFF32 R_ARM_BASE_PREL R_ARM_GOT_BREL R_ARM_GOT_PREL R_ARM_COPY "
    "R_ARM_TLS_GD32 R_ARM_TLS_LDM32 R_ARM_TLS_LDO32 R_ARM_TLS_IE32 R_ARM_TLS_LE32 "
    "R_ARM_TLS_DTPMOD32 R_ARM_TLS_DTPOFF32 R_ARM_TLS_TPOFF32".split()
)


def _signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def implicit_addends(
    arch: str, endian: str, data: bytes, relocs: Sequence[tuple[int, str, int]]
) -> list[int]:
    """The addend of each (offset, kind, symbol index) relocation of a section, in file order."""
    if arch == "x86_32":
        return [_i386(data, offset, kind) for offset, kind, _ in relocs]
    if arch.startswith("mips_32"):
        return _mips(endian, data, relocs)
    if arch.startswith("arm_32"):
        return [_arm(endian, data, offset, kind) for offset, kind, _ in relocs]
    raise FormatError(f"relocations without addends are not supported for {arch}")


def _i386(data: bytes, offset: int, kind: str) -> int:
    width = _I386_WIDTHS.get(kind, 4)
    if offset + width > len(data):
        return 0  # zero-filled at load time
    return int.from_bytes(data[offset : offset + width], "little", signed=True)


def _mips(endian: str, data: bytes, relocs: Sequence[tuple[int, str, int]]) -> list[int]:
    addends = [0] * len(relocs)
    waiting: list[tuple[int, int, int]] = []  # (position, symbol, high half) of HI16 relocations
    for position, (offset, kind, symbol) in enumerate(relocs):
        (word,) = struct.unpack_from(f"{endian}I", data, offset)
        if kind in _MIPS_HIGH16:
            waiting.append((position, symbol, (word & 0xFFFF) << 16))
        elif kind in _MIPS_LOW16:
            addends[position] = low = _signed(word, 16)
            if kind == "R_MIPS_LO16":
                paired = set()
                for high_position, high_symbol, high in waiting:
                    if high_symbol == symbol:
                        addends[high_position] = _signed(high + low, 32)
                        if relocs[high_position][1] == "R_MIPS_HI16":
                            paired.add(addends[high_position])
                # Both sites must name the same symbol-relative address when sliced.
                if len(paired) == 1:
                    addends[position] = paired.pop()
                waiting = [entry for entry in waiting if entry[1] != symbol]
        elif kind == "R_MIPS_26":
            addends[position] = (word & 0x03FFFFFF) << 2
        elif kind == "R_MIPS_PC16":
            addends[position] = _signed(word, 16) << 2
        elif kind in ("R_MIPS_32", "R_MIPS_REL32", "R_MIPS_GPREL32"):
            addends[position] = _signed(word, 32)
        elif kind == "R_MIPS_DVP_27_S4":  # the address in a DMA tag, in units of 16 bytes
            addends[position] = word & 0x7FFFFFF0
        elif kind not in ("R_MIPS_NONE", "R_MIPS_JALR"):
            raise FormatError(f"cannot read the addend of {kind} at {offset:#x}")
    for position, _, high in waiting:  # a GOT16 for a global symbol has no LO16
        if relocs[position][1] == "R_MIPS_HI16":
            raise FormatError(f"orphan R_MIPS_HI16 at {relocs[position][0]:#x} without matching LO16")
        addends[position] = _signed(high, 32)
    return addends


def _arm(endian: str, data: bytes, offset: int, kind: str) -> int:
    if kind in ("R_ARM_NONE", "R_ARM_V4BX"):
        return 0
    if kind in ("R_ARM_THM_JUMP11", "R_ARM_THM_JUMP8"):
        bits = 11 if kind.endswith("11") else 8
        return _signed(struct.unpack_from(f"{endian}H", data, offset)[0], bits) << 1
    if kind == "R_ARM_THM_PC8":
        imm = struct.unpack_from(f"{endian}H", data, offset)[0] & 255
        return ((imm * 4 + 4) & 1023) - 4
    if kind.startswith("R_ARM_THM_"):
        first, second = struct.unpack_from(f"{endian}HH", data, offset)
        if kind in ("R_ARM_THM_CALL", "R_ARM_THM_PC22", "R_ARM_THM_JUMP24"):
            return thumb_distance(first, second)
        if kind == "R_ARM_THM_PC12":
            return (second & 4095) * (1 if first & 128 else -1)
        if kind.startswith("R_ARM_THM_MOV"):
            parts = (first & 0xF) << 12 | (first >> 10 & 1) << 11
            return _signed(parts | (second >> 12 & 7) << 8 | second & 0xFF, 16)
    else:
        (word,) = struct.unpack_from(f"{endian}I", data, offset)
        if kind in _ARM_WORDS:
            return _signed(word, 32)
        if kind == "R_ARM_PREL31":
            return _signed(word, 31)
        if kind in ("R_ARM_CALL", "R_ARM_JUMP24", "R_ARM_PC24", "R_ARM_PLT32"):
            h = word >> 23 & 2 if word >> 28 == 15 else 0
            return (_signed(word, 24) << 2) + h
        if kind == "R_ARM_LDR_PC_G0":
            return (word & 4095) * (1 if word & 0x800000 else -1)
        if kind.startswith("R_ARM_MOV"):
            return _signed((word >> 16 & 0xF) << 12 | word & 0xFFF, 16)
    raise FormatError(f"cannot read the addend of {kind} at {offset:#x}")
