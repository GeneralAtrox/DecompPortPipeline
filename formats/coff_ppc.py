"""Relocations of Xbox 360 COFF objects (machine 0x01F2).

The file's own tables are little-endian and the contents of its sections are big-endian. A split
address takes two records: REFHI or REFLO, and right after it a PAIR whose symbol field is not a
symbol but the other half of the displacement.
"""
from __future__ import annotations

from typing import Callable, Iterable

from core.schema import RelocSite
from formats.base import FormatError, SectionView, SymbolDef

MACHINE, ARCH = 0x01F2, "ppc_xenon_be"
LTCG_MAGIC = bytes.fromhex("0000ffff0100f201")  # what `cl /GL` writes instead of an object
_BIGOBJ_IDS = (
    bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8"),  # D1BAA1C7-BAEE-4BA9-AF20-FAF66AA4DCB8, little endian
    bytes.fromhex("d1baa1c7baeea94baf20faf66aa4dcb8"),  # alternate spelling accepted by the COFF reader
)
BUILD_STAMP = ".XBLD$W"  # the compiler's own version, which no code refers to

_PREFIX = "IMAGE_REL_PPC_"
KINDS = {
    1: "ADDR64", 2: "ADDR32", 3: "ADDR24", 4: "ADDR16", 5: "ADDR14", 6: "REL24", 7: "REL14",
    10: "ADDR32NB", 11: "SECREL", 12: "SECTION", 15: "SECREL16", 16: "REFHI", 17: "REFLO",
    19: "SECRELLO", 20: "SECRELHI", 21: "GPREL",
}  # fmt: skip
_REFHI, _REFLO, _PAIR, _SECREL16 = 16, 17, 18, 15
_TYPE_BITS = 0xFF  # above them: NEG 0x100, BRTAKEN 0x200, BRNTAKEN 0x400, TOCDEFN 0x800
_BRANCH_HINTS = 0x600  # the linker may set the hint bit from these; Xenon's compilers never ask
REL24, REL14 = _PREFIX + "REL24", _PREFIX + "REL14"
REFHI, REFLO, REFLO_DS = _PREFIX + "REFHI", _PREFIX + "REFLO", _PREFIX + "REFLO_DS"
ADDR32 = _PREFIX + "ADDR32"
TLS_KINDS = frozenset({_PREFIX + "SECREL16", _PREFIX + "SECREL16_DS"})
DS_OPCODES = (58, 62)  # ld ldu lwa, std stdu: the low two bits choose the instruction

Row = tuple[int, int, int]  # (offset in the section, symbol index, type)


class LtcgObjectError(FormatError):
    """An object of the compiler's intermediate language, made with /GL. It holds no machine code
    until `link /LTCG` has generated it."""


def is_bigobj(data: bytes) -> bool:
    return (len(data) >= 56 and data.startswith(LTCG_MAGIC[:4])
            and int.from_bytes(data[4:6], "little") >= 2 and data[12:28] in _BIGOBJ_IDS)


def is_ltcg(data: bytes) -> bool:
    """Xenon ANON_OBJECT_HEADER, followed by at least the declared payload."""
    return (
        len(data) >= 32 and data[:4] == LTCG_MAGIC[:4] and data[12:28] not in _BIGOBJ_IDS
        and int.from_bytes(data[4:6], "little") >= 1 and data[6:8] == LTCG_MAGIC[6:8]
        and 0 < int.from_bytes(data[28:32], "little") <= len(data) - 32
    )


def refuse_ltcg(data: bytes) -> None:
    if is_bigobj(data):
        return
    if is_ltcg(data):
        raise LtcgObjectError(
            "a /GL object holds intermediate language, not PowerPC code: "
            "generate the code with `link /LTCG` and compare that"
        )
    if data.startswith(LTCG_MAGIC[:4]) and data[4:6] != bytes(2):
        raise FormatError("invalid anonymous COFF header or SizeOfData")


def without_pairs(rows: Iterable[Row]) -> list[Row]:
    """The rows that change a field; a PAIR only completes the one before it."""
    return [row for row in rows if row[2] & _TYPE_BITS != _PAIR]


def _signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def split_address(high: int, low: int) -> int:
    """The address that `lis rX, high` and a signed 16-bit displacement `low` make together."""
    return ((high << 16) + _signed(low, 16)) & 0xFFFFFFFF


def halves(address: int) -> tuple[int, int]:
    """(ha16, lo16): the reverse of `split_address`."""
    return (address + 0x8000) >> 16 & 0xFFFF, address & 0xFFFF


def _paired(section: SectionView, rows: list[Row]) -> Iterable[tuple[int, int, int, int]]:
    """(offset, symbol, type, other half). A split address without its PAIR is an error, and so
    is a PAIR that completes nothing."""
    index = 0
    while index < len(rows):
        offset, symbol, number = rows[index]
        index += 1
        kind, other = number & _TYPE_BITS, 0
        if kind in (_REFHI, _REFLO):
            follower = rows[index] if index < len(rows) else (0, 0, 0)
            if follower[2] & _TYPE_BITS != _PAIR or follower[0] != offset:
                raise FormatError(f"{section.name}+{offset:#x}: a split address without its PAIR")
            other, index = follower[1] & 0xFFFF, index + 1
        elif kind == _PAIR:
            raise FormatError(f"{section.name}+{offset:#x}: a PAIR that follows no split address")
        yield offset, symbol, number, other


def _kind_and_addend(section: SectionView, offset: int, number: int, other: int) -> tuple[str, int]:
    """The addend is what the linker adds to the target's address."""
    if number & ~_TYPE_BITS or number not in KINDS:
        hint = " with a branch hint" if number & _BRANCH_HINTS else ""
        raise FormatError(f"{section.name}+{offset:#x}: relocation type {number:#x}{hint} is unknown")
    name = _PREFIX + KINDS[number]
    if name in (_PREFIX + "ADDR64", _PREFIX + "SECTION"):
        width = 8 if name.endswith("64") else 2
        return name, int.from_bytes(section.read(offset, width), "big", signed=True)
    word = int.from_bytes(section.read(offset, 4), "big")
    if name in (ADDR32, _PREFIX + "ADDR32NB", _PREFIX + "SECREL"):
        return name, _signed(word, 32)
    if offset & 3:
        raise FormatError(f"{section.name}+{offset:#x}: {name} is not at an instruction")
    # The compiler stores a branch's distance to the start of the section, not to the target.
    if name == REL24:
        return name, _signed(word & 0x03FFFFFC, 26) + offset + section.va
    if name == REL14:
        return name, _signed(word & 0xFFFC, 16) + offset + section.va
    if name == _PREFIX + "ADDR24":
        return name, _signed(word & 0x03FFFFFC, 26)
    if name == _PREFIX + "ADDR14":
        return name, _signed(word & 0xFFFC, 16)
    if number == _REFHI:
        return name, _signed((word & 0xFFFF) << 16, 32) + _signed(other, 16)
    low = word & 0xFFFF
    if number in (_REFLO, _SECREL16) and word >> 26 in DS_OPCODES:
        name, low = name + "_DS", low & 0xFFFC
    if number == _REFLO:
        return name, _signed(split_address(other, low), 32)
    return name, _signed(low, 16)


def read_relocs(
    section: SectionView,
    rows: list[Row],
    symbols: dict[int, SymbolDef],
    describe: Callable[[SymbolDef], str],
) -> tuple[RelocSite, ...]:
    """Every relocation of one section; `describe` gives a target's kind."""
    sites = []
    for offset, symbol, number, other in _paired(section, rows):
        if symbol not in symbols:
            raise FormatError(f"{section.name}+{offset:#x}: relocation names no symbol ({symbol})")
        kind, addend = _kind_and_addend(section, offset, number, other)
        target = symbols[symbol]
        default = target.weak_default if target.section_index is None else None
        sites.append(
            RelocSite(offset, kind, describe(target), target.name, addend, weak_default=default)
        )
    return tuple(sorted(sites, key=lambda site: site.offset))
