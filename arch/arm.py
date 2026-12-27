"""ARM and Thumb-2 little-endian instructions, direct transfers and PC-relative literal loads."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

import capstone

from arch.base import ArchAdapter, ArchError, DecoderPool, FrameInfo, InsnView, PcRelField
from core.schema import RelocSite

ARM, THUMB = "arm_32_le", "thumb_32_le"
CALL, JUMP = "R_ARM_CALL", "R_ARM_JUMP24"
TCALL, TJUMP = "R_ARM_THM_CALL", "R_ARM_THM_JUMP24"
LDR, LDR8, LDR12 = "R_ARM_LDR_PC_G0", "R_ARM_THM_PC8", "R_ARM_THM_PC12"
ABS = "R_ARM_ABS32"
_SHORT, _COND = "R_ARM_THM_JUMP11", "R_ARM_THM_JUMP8"
BRANCHES = (CALL, JUMP, TCALL, TJUMP, _SHORT, _COND)
_MASKS = {
    CALL: 0x00FFFFFF, JUMP: 0x00FFFFFF, TCALL: 0x2FFF07FF, TJUMP: 0x2FFF07FF,
    LDR: 0x00800FFF, LDR8: 0xFF, LDR12: 0x0FFF0080, ABS: 0xFFFFFFFF,
    _SHORT: 0x7FF, _COND: 0xFF,
}
_WRAP = 0xFFFFFFFF


def _signed(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def thumb_distance(first: int, second: int) -> int:
    sign = first >> 10 & 1
    i1, i2 = (1 ^ (second >> bit & 1) ^ sign for bit in (13, 11))
    value = sign << 23 | i1 << 22 | i2 << 21 | (first & 1023) << 11 | second & 2047
    return _signed(value, 24) * 2


def _arm(word: int, pc: int) -> tuple[str, int] | None:
    pc += 8
    if word & 0x0E000000 == 0x0A000000:
        off = _signed(word, 24) * 4
        if word >> 28 == 15:  # BLX immediate has H instead of the link bit
            return CALL, pc + off + (word >> 23 & 2)
        return (CALL if word & 0x01000000 else JUMP), pc + off
    if word >> 28 != 15 and word & 0x0F7F0000 == 0x051F0000:
        return LDR, pc + (word & 4095) * (1 if word & 0x800000 else -1)
    return None


def _thumb(word: int, pc: int) -> tuple[str, int] | None:
    first, second = word & 0xFFFF, word >> 16
    pc += 4
    if first & 0xF800 == 0x4800:
        return LDR8, (pc & ~3) + (first & 255) * 4
    if first & 0xFF7F == 0xF85F and second >> 12 != 15:
        return LDR12, (pc & ~3) + (second & 4095) * (1 if first & 128 else -1)
    if first & 0xF800 == 0xE000:
        return _SHORT, pc + _signed(first, 11) * 2
    if first & 0xF000 == 0xD000 and first >> 8 & 15 < 14:
        return _COND, pc + _signed(first, 8) * 2
    if first & 0xF800 == 0xF000:
        form = second & 0xD000
        off = thumb_distance(first, second)
        if form == 0xC000 and not second & 1:
            return TCALL, (pc & ~3) + off
        if form in (0x9000, 0xD000):
            return (TCALL if form == 0xD000 else TJUMP), pc + off
    return None


def _stops(word: int, thumb: bool) -> bool:
    if thumb:
        return (word & 0xFF87 == 0x4700 or word & 0xFF00 == 0xBD00
                or word & 0xF800 == 0xE000 or word & 0xD000F800 == 0x9000F000)
    return (word & 0xFFFFFFF0 == 0xE12FFF10 or word & 0xFFFF8000 == 0xE8BD8000
            or word == 0xE1A0F00E or word >> 24 == 0xEA)


def _thumb_edge(word: int, pc: int) -> int | None:
    """Direct conditional edges without a maskable relocation in this adapter."""
    first, second = word & 0xFFFF, word >> 16
    if first & 0xF500 == 0xB100:  # CBZ / CBNZ: i:imm5:0
        return pc + 4 + (first >> 3 & 64) + (first >> 2 & 62)
    if (first & 0xF800 == 0xF000 and second & 0xD000 == 0x8000
            and (first >> 6 & 15) < 14):  # B<cond>.W: S:J2:J1:imm6:imm11:0
        high = (first >> 10 & 1) << 19 | (second >> 11 & 1) << 18 | (second >> 13 & 1) << 17
        return pc + 4 + 2 * _signed(high | (first & 63) << 11 | second & 2047, 20)
    return None


def _local_offset(kind: str, target: int, va: int, site: RelocSite | None, linked: bool) -> int | None:
    if not linked and site and site.kind == kind:
        return site.addend if site.target_kind == "self" else None
    return (target - va) & _WRAP


def _thumb_code(
    code: bytes, va: int, sites: dict[int, RelocSite], linked: bool, incoming: set[int]
) -> set[int]:
    """Follow both paths of predicated transfers, even into a tentative pool.

    IT state advances once per instruction, including a 32-bit instruction. A fresh
    branch entry has no IT state. Revisit a halfword if its predication differs.
    """
    pending = [(at, 0) for at in {0, *incoming}]
    seen, protected = set(), set()
    while pending:
        at, mask = pending.pop()
        while 0 <= at <= len(code) - 2 and (at, mask) not in seen:
            seen.add((at, mask))
            first = int.from_bytes(code[at:at + 2], "little")
            size = 2 if first < 0xE800 else 4
            word = int.from_bytes(code[at:at + size], "little")
            protected.update(range(at, at + size))
            decoded = _thumb(word, va + at)
            if decoded and decoded[0] not in (LDR8, LDR12):
                local = _local_offset(*decoded, va, sites.get(at), linked)
                if local is not None:
                    pending.append((local, 0))
            elif (target := _thumb_edge(word, va + at)) is not None:
                pending.append(((target - va) & _WRAP, 0))
            if not mask and _stops(word, True):
                break
            if first & 0xFF00 == 0xBF00 and first & 15:  # IT, excluding hints such as NOP
                mask = first & 15
            else:
                mask = mask << 1 & 15
            at += size
    return protected


def _scan(code: bytes, va: int, thumb: bool, sites: Sequence[RelocSite], linked: bool):
    """Only a referenced, aligned word behind a control-flow break can be a pool pointer."""
    by_offset = {s.offset: s for s in sites}
    fields, loads, incoming, pools = [], set(), set(), set()
    at, stopped = 0, False
    while at + 2 <= len(code):
        if stopped and at in loads and (va + at) % 4 == 0 and at + 4 <= len(code):
            pools.add(at)
            at += 4
            continue
        word = int.from_bytes(code[at:at + 4], "little")
        size = 2 if thumb and (word & 0xFFFF) < 0xE800 else 4
        if at + size > len(code):
            break
        if size == 2:
            word &= 0xFFFF
        decoded = (_thumb if thumb else _arm)(word, va + at)
        if decoded:
            kind, target = decoded
            target &= _WRAP
            fields.append(PcRelField(at, size, kind, target, at + size))
            local = _local_offset(kind, target, va, by_offset.get(at), linked)
            if local is not None:
                if kind in (LDR, LDR8, LDR12):
                    if local > at:
                        loads.add(local)
                else:
                    incoming.add(local & ~3 if not thumb else local)
        elif thumb and (target := _thumb_edge(word, va + at)) is not None:
            incoming.add((target - va) & _WRAP)
        stopped = _stops(word, thumb)
        at += size
    if thumb and pools:
        incoming.update(_thumb_code(code, va, by_offset, linked, incoming))
    return fields, {p for p in pools if not any(p + i in incoming for i in range(4))}


class ArmAdapter(ArchAdapter):
    def __init__(self, thumb: bool = False):
        self.name, self.thumb = (THUMB if thumb else ARM), thumb
        self._decoders = DecoderPool(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB if thumb else 0)

    def disasm(self, code: bytes, base_va: int = 0) -> list[InsnView]:
        return [
            InsnView(va - base_va, size, op, args, code[va - base_va:va - base_va + size])
            for va, size, op, args in self._decoders.get().disasm_lite(code, base_va)
        ]

    def reloc_field(self, kind: str, offset: int) -> tuple[int, bytes]:
        if kind not in _MASKS:
            raise ArchError(f"{self.name}: unknown relocation kind {kind!r}")
        width = 2 if kind in (LDR8, _SHORT, _COND) else 4
        return offset, _MASKS[kind].to_bytes(width, "little")

    def mask_relocs(self, code, relocs):
        masked = bytearray(super().mask_relocs(code, relocs))
        for site in relocs:
            if site.kind == CALL and code[site.offset + 3] >> 4 == 15:
                masked[site.offset + 3] &= 0xFE
        return bytes(masked)

    def pcrel_fields(self, code, base_va, relocs=(), *, linked=False):
        return _scan(code, base_va, self.thumb, relocs, linked)[0]

    def check_mode(self, code: bytes, site: RelocSite) -> RelocSite:
        """Only BLX immediate switches instruction sets on a direct transfer."""
        if site.target_thumb is None or site.kind not in BRANCHES:
            return site
        word = int.from_bytes(code[site.offset:site.offset + 4], "little")
        exchange = (site.kind == CALL and word >> 28 == 15
                    or site.kind == TCALL and word & 0xD0000000 == 0xC0000000)
        if (self.thumb ^ exchange) != site.target_thumb:
            return replace(site, target_kind="invalid", target_name="wrong branch destination mode")
        return site

    def checked_sites(self, code, sites, *, linked, base_va=0):
        fields, pools = _scan(code, base_va, self.thumb, sites, linked)
        allowed = {field.offset: field.kind for field in fields}
        allowed.update(dict.fromkeys(pools, ABS))
        alignment = 2 if self.thumb else 4
        return tuple(
            self.check_mode(code, s) if not base_va % alignment and allowed.get(s.offset) == s.kind
            else replace(s, target_kind="invalid", target_name="incompatible ARM mode or operand")
            for s in sites
        )

    def analyze_frame(self, code, relocs=()):
        return FrameInfo()
