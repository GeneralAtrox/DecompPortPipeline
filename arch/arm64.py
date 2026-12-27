"""Little-endian AArch64 branch fields and straight-line ADRP data flow."""
from __future__ import annotations

import struct
from collections.abc import Iterator, Sequence
from dataclasses import replace

import capstone

from arch.base import ArchAdapter, ArchError, DecoderPool, FrameInfo, InsnView, PcRelField
from core.schema import RelocSite

CALL, JUMP = "R_AARCH64_CALL26", "R_AARCH64_JUMP26"
COND, TEST = "R_AARCH64_CONDBR19", "R_AARCH64_TSTBR14"
PAGE, ADD = "R_AARCH64_ADR_PREL_PG_HI21", "R_AARCH64_ADD_ABS_LO12_NC"
DYNAMIC_WIDTHS = {
    "R_AARCH64_GLOB_DAT": 8, "R_AARCH64_JUMP_SLOT": 8, "R_AARCH64_RELATIVE": 8,
    "R_AARCH64_TLS_DTPMOD64": 8, "R_AARCH64_TLS_DTPREL64": 8, "R_AARCH64_TLS_TPREL64": 8,
    "R_AARCH64_TLSDESC": 16, "R_AARCH64_IRELATIVE": 8,
}
_SCALE = {f"R_AARCH64_LDST{8 << n}_ABS_LO12_NC": n for n in range(5)}
_MASKS = {
    CALL: 0x03FFFFFF, JUMP: 0x03FFFFFF, COND: 0x00FFFFE0, TEST: 0x0007FFE0,
    PAGE: 0x60FFFFE0, ADD: 0x003FFC00, **dict.fromkeys(_SCALE, 0x003FFC00),
    "R_AARCH64_ABS32": 0xFFFFFFFF, "R_AARCH64_PREL32": 0xFFFFFFFF,
    "R_AARCH64_ABS64": 0xFFFFFFFFFFFFFFFF,
}
_WRAP = (1 << 64) - 1


def _signed(value: int, width: int) -> int:
    sign = 1 << (width - 1)
    return (value & (sign - 1)) - (value & sign)


def _words(code: bytes) -> Iterator[tuple[int, int]]:
    for at in range(0, len(code) - 3, 4):
        yield at, struct.unpack_from("<I", code, at)[0]


def _branches(code: bytes, va: int) -> Iterator[PcRelField]:
    for at, word in _words(code):
        if word & 0x7C000000 == 0x14000000:
            kind, distance = CALL if word >> 31 else JUMP, _signed(word, 26)
        elif word & 0xFF000010 == 0x54000000 or word & 0x7E000000 == 0x34000000:
            kind, distance = COND, _signed(word >> 5, 19)
        elif word & 0x7E000000 == 0x36000000:
            kind, distance = TEST, _signed(word >> 5, 14)
        else:
            continue
        yield PcRelField(at, 4, kind, (va + at + distance * 4) & _WRAP, at + 4)


def _scale(word: int) -> int | None:
    """Unsigned immediate LDR/STR, including SIMD Q. Exclude prefetch and reserved forms."""
    if word & 0x3B000000 != 0x39000000:
        return None
    size, op = word >> 30, word >> 22 & 3
    if op < 2:
        return size
    if word & (1 << 26):
        return 4 if size == 0 else None
    return None  # signed extension loads are outside the LDR/STR subset


def _writes(word: int) -> int | None:
    """31 means no tracked register. Unknown effects and control transfers end the proof."""
    if word == 0xD503201F:
        return 31
    if _scale(word) is not None:
        return word & 31 if word & (1 << 22) and not word & (1 << 26) else 31
    if word & 0x1C000000 == 0x10000000 or word & 0x1E000000 == 0x0A000000:
        return word & 31
    return None


def _pairs(code: bytes, sites: Sequence[RelocSite], va: int, linked: bool) -> dict[int, int]:
    by_offset = {s.offset: s for s in sites}
    incoming = set()
    for branch in _branches(code, va):
        # An unlinked relocation holds an addend. Only a self edge names a local destination.
        if not linked and (site := by_offset.get(branch.offset)):
            if site.target_kind == "self":
                incoming.add(site.addend)
        else:
            incoming.add((branch.target - va) & _WRAP)
    live, found = {}, {}
    for at, word in _words(code):
        if at in incoming:
            live.clear()
        site = by_offset.get(at)
        rd, rn = word & 31, word >> 5 & 31
        if site and rn in live and (site.kind == ADD or site.kind in _SCALE):
            high, page = live[rn]
            if site.kind == ADD:
                compatible = word & 0x7FC00000 == 0x11000000
            else:
                compatible = _scale(word) == _SCALE[site.kind]
            displacement = (word >> 10 & 0xFFF) << _SCALE.get(site.kind, 0)
            address = (page + displacement) & _WRAP
            # W-register ADD truncates the result. Scaled offsets must stay on the page.
            if site.kind == ADD and not word >> 31 and address > 0xFFFFFFFF and linked:
                compatible = False
            if (compatible and displacement < 4096 and high.target_name == site.target_name
                    and high.addend == site.addend and high.target_kind == site.target_kind
                    and (not linked or found.get(high.offset, address) == address)):
                found[at] = found[high.offset] = address
        dest = _writes(word)
        if dest is None:
            live.clear()
        else:
            live.pop(dest, None)
        if site and site.kind == PAGE and word & 0x9F000000 == 0x90000000 and rd != 31:
            imm = (word >> 5 & 0x7FFFF) << 2 | (word >> 29 & 3)
            live[rd] = site, (((va + at) & ~4095) + (_signed(imm, 21) << 12)) & _WRAP
    return found


class Arm64Adapter(ArchAdapter):
    name = "arm_64_le"

    def __init__(self):
        self._decoders = DecoderPool(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)

    def disasm(self, code: bytes, base_va: int = 0) -> list[InsnView]:
        return [
            InsnView(va - base_va, size, op, args, code[va - base_va:va - base_va + size])
            for va, size, op, args in self._decoders.get().disasm_lite(code, base_va)
        ]

    def reloc_field(self, kind: str, offset: int) -> tuple[int, bytes]:
        if kind in DYNAMIC_WIDTHS:
            return offset, b"\xff" * DYNAMIC_WIDTHS[kind]
        if kind not in _MASKS:
            raise ArchError(f"{self.name}: unknown relocation kind {kind!r}")
        return offset, _MASKS[kind].to_bytes(8 if kind == "R_AARCH64_ABS64" else 4, "little")

    def pcrel_fields(self, code, base_va, relocs=(), *, linked=False):
        return list(_branches(code, base_va))

    def checked_sites(self, code, sites, *, linked, base_va=0):
        branches = {f.offset: f.kind for f in _branches(code, base_va)}
        pairs = _pairs(code, sites, base_va, linked)
        return tuple(
            s if not (base_va % 4 or s.offset % 4) and (
                branches.get(s.offset) == s.kind or s.offset in pairs and (
                    s.kind in (PAGE, ADD) or s.kind in _SCALE))
            else replace(s, target_kind="invalid", target_name="incompatible AArch64 operand or pair")
            for s in sites
        )

    def addresses(self, code, sites, base_va):
        return _pairs(code, sites, base_va, True)

    def analyze_frame(self, code, relocs=()):
        return FrameInfo()
