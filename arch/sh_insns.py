"""Single SuperH instructions: branches, and loads from literal pools."""
from __future__ import annotations

import struct
from typing import Callable, Literal, NamedTuple, Sequence

NOP, RTS, RTE = 0x0009, 0x000B, 0x002B


# What only the SH-2 has, by (mask, value)
SH2_ONLY = {
    "bt.s/bf.s": (0xFD00, 0x8D00), "braf/bsrf": (0xF0DF, 0x0003), "dmul.l": (0xF007, 0x3005),
    "mac.l": (0xF00F, 0x000F), "dt": (0xF0FF, 0x4010), "mul.l": (0xF00F, 0x0007),
}  # fmt: skip


def sign_extend(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


class Branch(NamedTuple):
    kind: Literal["bra", "bsr", "bt", "bf", "bt.s", "bf.s", "braf", "bsrf", "jmp", "jsr", "rts", "rte"]
    delayed: bool
    target: int | None  # None where a register holds it
    register: int | None = None

    @property
    def is_call(self) -> bool:
        return self.kind in ("bsr", "bsrf", "jsr")

    @property
    def falls_through(self) -> bool:
        return self.is_call or self.kind[:2] in ("bt", "bf")


_CONDITIONAL = {0x8900: "bt", 0x8B00: "bf", 0x8D00: "bt.s", 0x8F00: "bf.s"}
_BY_REGISTER = {0x0023: "braf", 0x0003: "bsrf", 0x402B: "jmp", 0x400B: "jsr"}


def branch_of(word: int, pc: int) -> Branch | None:
    """The branch that `word` is at `pc`, or None. `trapa` is no branch here: it returns."""
    if word in (RTS, RTE):
        return Branch("rts" if word == RTS else "rte", True, None)
    if kind := _CONDITIONAL.get(word & 0xFF00):
        return Branch(kind, kind.endswith(".s"), pc + 4 + 2 * sign_extend(word, 8))
    if word >> 12 in (0xA, 0xB):
        kind = "bra" if word >> 12 == 0xA else "bsr"
        return Branch(kind, True, pc + 4 + 2 * sign_extend(word, 12))
    if kind := _BY_REGISTER.get(word & 0xF0FF):
        return Branch(kind, True, None, word >> 8 & 15)
    return None


class PoolLoad(NamedTuple):
    kind: Literal["mov.w", "mov.l", "mova"]
    register: int
    address: int
    width: int  # 0 for `mova`, which reads nothing


def pool_load(word: int, pc: int) -> PoolLoad | None:
    """The PC-relative load or `mova` that `word` is at `pc`. Only the longword forms round the
    address down to a multiple of four."""
    distance = word & 0xFF
    if word >> 12 == 0x9:
        return PoolLoad("mov.w", word >> 8 & 15, pc + 4 + 2 * distance, 2)
    if word >> 12 == 0xD:
        return PoolLoad("mov.l", word >> 8 & 15, (pc + 4 & ~3) + 4 * distance, 4)
    if word >> 8 == 0xC7:
        return PoolLoad("mova", 0, (pc + 4 & ~3) + 4 * distance, 0)
    return None


def shifted_reference(word: int, pc: int, placed_pc: int) -> bool:
    """Does an unchanged displacement still address the same section offset?"""
    before, after = pool_load(word, pc), pool_load(word, placed_pc)
    return bool(before and after and before.address - pc != after.address - placed_pc)


def halfwords(code: bytes, endian: str) -> tuple[int, ...]:
    whole = len(code) & ~1
    return struct.unpack(f"{endian}{whole // 2}H", code[:whole])


Reader = Callable[[int, int], "int | None"]  # (address, width) -> unsigned value, None outside


def reader_of(code: bytes, base: int, endian: str) -> Reader:
    order = "big" if endian == ">" else "little"

    def read(address: int, width: int) -> int | None:
        at = address - base
        return int.from_bytes(code[at : at + width], order) if 0 <= at <= len(code) - width else None

    return read


def behind_padding(words: Sequence[int], index: int) -> int:
    """The first halfword from `index` on that is no `nop`, which is what aligns a loop."""
    return next((at for at in range(index, len(words)) if words[at] != NOP), index)
