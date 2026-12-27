"""Shared little-endian MIPS32 fields and instructions used by PS1, PS2 and PSP."""
from __future__ import annotations

import struct
from typing import Iterable, Iterator, Sequence

import capstone

from arch.base import ArchAdapter, ArchError, DecoderPool, FrameInfo, InsnView, PcRelField
from core.schema import RelocSite

PROFILES = ("mips_32_le", "mips_r3000", "mips_r5900", "mips_allegrex")
JUMP, BRANCH = "R_MIPS_26", "R_MIPS_PC16"
HIGH, LOW, GP = "R_MIPS_HI16", "R_MIPS_LO16", "R_MIPS_GPREL16"
_MASKS = {
    "R_MIPS_32": b"\xff" * 4, JUMP: b"\xff\xff\xff\x03",
    **dict.fromkeys((HIGH, LOW, GP, BRANCH), b"\xff\xff\0\0"),
}
_WRAP = 0xFFFFFFFF
_MEMORY = {*range(32, 47), 48, 49, 50, 53, 54, 55, 56, 57, 58, 61, 62, 63}


def gp_evidence(values: Iterable[int]) -> int | None:
    """A missing or contradictory anchor cannot prove a GP-relative address."""
    bases = set(values)
    if len(bases) == 1:
        base = bases.pop()
        if 0 <= base <= _WRAP:
            return base
    return None


def _words(code: bytes) -> Iterator[tuple[int, int]]:
    for at in range(0, len(code) - 3, 4):
        yield at, struct.unpack_from("<I", code, at)[0]


def _low(word: int) -> int:
    return (word & 0x7FFF) - (word & 0x8000)


def _branch(word: int) -> bool:
    op, rt = word >> 26, word >> 16 & 31
    if op == 1:
        return rt in (0, 1, 2, 3, 16, 17, 18, 19)
    if op in (16, 17, 18):
        return word >> 21 & 31 == 8
    return op in (4, 5, 20, 21) or op in (6, 7, 22, 23) and rt == 0


def _transfer(word: int) -> bool:
    return word >> 26 in (2, 3) or _branch(word) or word >> 26 == 0 and word & 63 in (8, 9)


def jump_target(word: int, pc: int) -> int:
    """The upper four address bits come from the PC of the delay slot."""
    return ((pc + 4) & 0xF0000000) | (word & 0x03FFFFFF) << 2


def _compatible(kind: str, word: int) -> bool:
    op, rs, rt = word >> 26, word >> 21 & 31, word >> 16 & 31
    if kind == JUMP:
        return op in (2, 3)
    if kind == BRANCH:
        return _branch(word)
    if kind == HIGH:
        return op == 15 and rs == 0 and rt != 0
    if kind in (LOW, GP):
        signed = op in (8, 9, 24, 25) or op in _MEMORY
        if kind == GP:
            return signed and rs == 28
        return signed or op == 13
    return False  # R_MIPS_32 is a data pointer


def _writes(word: int) -> int | None:
    """Destination GPR, zero for no write, None for a possible barrier."""
    op = word >> 26
    if op == 0:
        return None if word & 63 in (12, 13) else word >> 11 & 31
    if op in (40, 41, 42, 43, 44, 45, 46, 57, 58, 61, 62, 63):
        return 0
    if 8 <= op <= 15 or op in (24, 25) or op in _MEMORY:
        return word >> 16 & 31
    return None


def split_addresses(code: bytes, sites: Sequence[RelocSite]) -> dict[int, int]:
    """A low operand must consume a live LUI of the same symbol and addend.

    A branch takes effect after its delay slot. Don't propagate register values into
    another basic block or through an instruction with unknown register effects.
    """
    halves = {s.offset: s for s in sites if s.kind in (HIGH, LOW)}
    if not halves:
        return {}
    live, found = {}, {}
    delay = False
    for at, word in _words(code):
        site = halves.get(at)
        rs, rt = word >> 21 & 31, word >> 16 & 31
        if site and site.kind == LOW and rs in live and _compatible(LOW, word):
            high, bits = live[rs]
            same_symbol = high.target_name == site.target_name and high.addend == site.addend
            if same_symbol and (word >> 26 != 13 or _low(word) >= 0):
                found[at] = found[high.offset] = (bits + _low(word)) & _WRAP
        transfer = _transfer(word)
        if transfer:
            live.pop(31, None)
        elif (dest := _writes(word)) is None:
            live.clear()
        else:
            live.pop(dest, None)
        if site and site.kind == HIGH and _compatible(HIGH, word):
            live[rt] = site, (word & 0xFFFF) << 16
        if delay:
            live.clear()
        delay = transfer
    return found


def linked_addresses(code: bytes, sites: Sequence[RelocSite], gp: int | None) -> dict[int, int]:
    found = split_addresses(code, sites)
    if gp is not None:
        for site in sites:
            if site.kind == GP and site.offset + 4 <= len(code):
                word = struct.unpack_from("<I", code, site.offset)[0]
                found[site.offset] = (gp + _low(word)) & _WRAP
    return found


class MipsAdapter(ArchAdapter):
    name = PROFILES[0]

    def __init__(self):
        self._decoders = DecoderPool(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32)

    def disasm(self, code: bytes, base_va: int = 0) -> list[InsnView]:
        result = [
            InsnView(at - base_va, size, name, args, code[at - base_va:at - base_va + size])
            for at, size, name, args in self._decoders.get().disasm_lite(code, base_va)
        ]
        end = result[-1].offset + result[-1].size if result else 0
        if end < len(code):
            result.append(InsnView(end, len(code) - end, ".byte", code[end:].hex(), code[end:]))
        return result

    def reloc_field(self, kind: str, offset: int) -> tuple[int, bytes]:
        if kind not in _MASKS:
            raise ArchError(f"{self.name}: unknown relocation kind {kind!r}")
        return offset, _MASKS[kind]

    def checked_sites(
        self, code: bytes, sites: Sequence[RelocSite], *, linked: bool
    ) -> Sequence[RelocSite]:
        pairs = split_addresses(code, sites)
        gp_end = len(code)
        if any(s.kind == GP for s in sites):
            for at, word in _words(code):
                if not _transfer(word) and _writes(word) in (None, 28):
                    gp_end = at + 4
                    break
        checked = []
        for site in sites:
            at = site.offset
            word = int.from_bytes(code[at:at + 4], "little")
            extent = 8 if site.kind in (JUMP, BRANCH) else 4
            if (at % 4 or at + extent > len(code) or not _compatible(site.kind, word)
                    or site.kind == GP and at >= gp_end
                    or site.kind in (HIGH, LOW) and at not in pairs):
                site = RelocSite(at, site.kind, "invalid", "incompatible MIPS instruction or pair")
            checked.append(site)
        return tuple(checked)

    def pcrel_fields(
        self, code: bytes, base_va: int, relocs: Sequence[RelocSite] = (), *, linked: bool = False
    ) -> list[PcRelField]:
        fields = []
        for at, word in _words(code):
            pc = base_va + at
            if word >> 26 in (2, 3):
                kind, target = JUMP, jump_target(word, pc)
            elif _branch(word):
                kind, target = BRANCH, (pc + 4 + 4 * _low(word)) & _WRAP
            else:
                continue
            fields.append(PcRelField(at, 4, kind, target, at + 4))
        return fields

    def analyze_frame(self, code: bytes, relocs: Sequence[RelocSite] = ()) -> FrameInfo:
        stack, saved, fp = 0, [], False
        for _, word in _words(code[:128]):
            if _transfer(word):
                break
            if word >> 16 in (0x27BD, 0x67BD) and _low(word) < 0:
                stack = -_low(word)
            if word >> 26 in (43, 63) and word >> 21 & 31 == 29:
                reg = word >> 16 & 31
                if reg in (30, 31) or 16 <= reg <= 23:
                    saved.append({30: "fp", 31: "ra"}.get(reg, f"s{reg - 16}"))
            fp |= word in (0x03A0F021, 0x03A0F025)
        return FrameInfo(stack, tuple(saved), fp)
