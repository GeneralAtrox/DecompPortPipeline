"""PS-X EXE load image and the initial register values in its 2 KiB header."""
from __future__ import annotations

import struct
from dataclasses import dataclass

from formats.base import BinaryImage, FormatError, SectionView, take

MAGIC = b"PS-X EXE"
_HEADER = 0x800


@dataclass(frozen=True, eq=False)
class PsxImage(BinaryImage):
    gp0: int = 0
    s_addr: int = 0
    s_offset: int = 0


def parse_psx_exe(data: bytes, binary_id: str = "", build_id: str = "") -> PsxImage:
    header = take(data, 0, _HEADER, "PS-X EXE header")
    if not header.startswith(MAGIC):
        raise FormatError("bad PS-X EXE magic")
    pc0, gp0, t_addr, t_size, b_addr, b_size, s_addr, delta = struct.unpack_from(
        "<4I8x4I", header, 0x10
    )
    end, b_end = t_addr + t_size, b_addr + b_size
    if end > 1 << 32 or b_end > 1 << 32 or s_addr + delta >= 1 << 32:
        raise FormatError("PS-X EXE address overflow")
    if (pc0 | t_addr | t_size) & 3 or not t_addr <= pc0 < end:
        raise FormatError("invalid PS-X EXE text range or entry point")
    payload = take(data, _HEADER, t_size, "PS-X EXE payload")
    # Text and initialized data share one load region with no access flags.
    sections = [SectionView(1, ".text", t_addr, t_size, _HEADER, payload,
                            executable=True, access_known=False)]
    if b_size:
        if (b_addr | b_size) & 3 or b_addr < end and t_addr < b_end:
            raise FormatError("invalid or overlapping PS-X EXE BSS")
        sections.append(SectionView(2, ".bss", b_addr, b_size, 0, b"", bss=True))
    return PsxImage("psx_exe", "mips_32_le", "little", tuple(sections), entry_point=pc0,
                    binary_id=binary_id, build_id=build_id, gp0=gp0, s_addr=s_addr, s_offset=delta)
