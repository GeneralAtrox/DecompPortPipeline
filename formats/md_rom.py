"""Mega Drive / Genesis cartridges: a big-endian image that starts with the 64 vectors of the MC68000
and, at 0x100, the console's own header.

The whole image lies at address 0. Only the first 4 MiB can be seen at once: a longer cartridge has a
mapper (Sega's SSF2 one), so its later part has no address of its own and is only counted here.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from functools import cached_property

from formats.base import BinaryImage, FormatError, SectionView, SymbolDef

VECTORS, HEADER_AT, CODE_AT = 64, 0x100, 0x200
LINEAR_LIMIT = 0x400000
WORK_RAM = 0xE00000
_MAGIC = b"SEGA"
_SMD_HEADER, _SMD_BLOCK = 0x200, 0x4000
_NAMES = {
    1: "reset", 2: "bus_error", 3: "address_error", 4: "illegal", 5: "zero_divide", 6: "chk",
    7: "trapv", 8: "privilege", 9: "trace", 10: "line_a", 11: "line_f", 24: "spurious",
    25: "level1", 26: "extint", 27: "level3", 28: "hint", 29: "level5", 30: "vint", 31: "nmi",
    **{32 + number: f"trap{number}" for number in range(16)},
}  # fmt: skip


@dataclass(frozen=True)
class Sram:
    """The cartridge's own memory. `lanes` is `both`, `even` or `odd`: which bytes of a word exist."""

    first: int
    last: int
    lanes: str
    is_saved: bool


@dataclass(frozen=True)
class MdHeader:
    system: str
    copyright: str
    domestic_title: str
    overseas_title: str
    serial: str
    checksum: int  # as the header has it
    devices: str
    rom_range: tuple[int, int]
    ram_range: tuple[int, int]
    region: str
    sram: Sram | None


@dataclass(frozen=True, eq=False)
class MdRom(BinaryImage):
    """`vectors[0]` is the first stack pointer and `vectors[1]` where the program starts."""

    vectors: tuple[int, ...] = ()
    header: MdHeader | None = None
    rom: bytes = b""
    ssf2_banked: bool = False

    @cached_property
    def computed_checksum(self) -> int:
        """The sum of all words behind the header, as the console's programs work it out."""
        body = self.rom[CODE_AT:]
        return (sum(body[0::2]) * 256 + sum(body[1::2])) & 0xFFFF


def is_smd(data: bytes) -> bool:
    """A dump of the Super Magic Drive: blocks of 16 KiB, first all odd bytes and then all even ones."""
    if len(data) % _SMD_BLOCK != _SMD_HEADER or len(data) < _SMD_HEADER + _SMD_BLOCK:
        return False
    if data[8:10] == b"\xaa\xbb":
        return True
    odd, even = data[_SMD_HEADER:][:_SMD_BLOCK // 2], data[_SMD_HEADER + _SMD_BLOCK // 2 :]
    first = bytes(byte for pair in zip(even[0x80:0x84], odd[0x80:0x84]) for byte in pair)
    return _MAGIC in first


def has_md_magic(data: bytes) -> bool:
    return data[HEADER_AT : HEADER_AT + 4] == _MAGIC or data[HEADER_AT : HEADER_AT + 5] == b" SEGA"


def _damage(data: bytes) -> str | None:
    """Why the image cannot be a cartridge, although it may have the name of the console."""
    if len(data) < CODE_AT or len(data) % 2:
        return f"a cartridge has an even size of 0x200 bytes or more, not {len(data):#x}"
    stack, start = struct.unpack_from(">2I", data)
    if stack % 2 or (stack - 2) & 0xFFFFFF < WORK_RAM:
        return f"the first stack pointer {stack:#x} is not in work RAM"
    if start % 2 or not CODE_AT <= start <= min(len(data), LINEAR_LIMIT) - 2:
        return f"the program starts at {start:#x}, which is no place for code"
    return None


def is_md_rom(data: bytes) -> bool:
    return has_md_magic(data) and _damage(data) is None


def _text(data: bytes, first: int, end: int) -> str:
    """Titles are in ASCII or Shift-JIS, padded with blanks."""
    return " ".join(data[first:end].decode("shift_jis", "replace").replace("\0", " ").split())


def _sram(data: bytes) -> Sram | None:
    if data[0x1B0:0x1B2] != b"RA":
        return None
    first, last = struct.unpack_from(">2I", data, 0x1B4)
    lanes = {0: "both", 2: "even", 3: "odd"}.get(data[0x1B2] >> 3 & 3, "both")
    return Sram(first, last, lanes, bool(data[0x1B2] & 0x40))


def _header(data: bytes) -> MdHeader:
    rom_first, rom_last, ram_first, ram_last = struct.unpack_from(">4I", data, 0x1A0)
    return MdHeader(
        _text(data, 0x100, 0x110), _text(data, 0x110, 0x120), _text(data, 0x120, 0x150),
        _text(data, 0x150, 0x180), _text(data, 0x180, 0x18E), struct.unpack_from(">H", data, 0x18E)[0],
        _text(data, 0x190, 0x1A0), (rom_first, rom_last), (ram_first, ram_last),
        _text(data, 0x1F0, 0x200), _sram(data),
    )  # fmt: skip


def _vector_symbols(vectors: tuple[int, ...], end: int) -> tuple[SymbolDef, ...]:
    """One for each vector but the stack pointer, named by its number. A handler may be in RAM."""
    found = []
    for number, va in enumerate(vectors[1:], 1):
        name = f"vec_{number:02}_{_NAMES.get(number, 'reserved')}"
        inside = CODE_AT <= va < end and va % 2 == 0
        section, index = (".rom", 3) if inside else (None, None)
        offset = va - CODE_AT if inside else 0
        found.append(
            SymbolDef(name, section, index, offset, va, 0, "label" if inside else "absolute", inside)
        )
    return tuple(found)


def parse_md_rom(data: bytes, binary_id: str = "", build_id: str = "") -> MdRom:
    if is_smd(data):
        raise FormatError("interleaved .smd dump; convert to linear big-endian .md/.bin")
    if not has_md_magic(data):
        raise FormatError("no 'SEGA' at 0x100, so not a Mega Drive cartridge")
    if why := _damage(data):
        raise FormatError(why)
    vectors = struct.unpack_from(f">{VECTORS}I", data)
    end = min(len(data), LINEAR_LIMIT)

    def section(index: int, name: str, first: int, stop: int, executable: bool) -> SectionView:
        return SectionView(
            index, name, first, stop - first, first, data[first:stop], executable, readonly=True
        )

    sections = [section(1, ".vectors", 0, HEADER_AT, False), section(2, ".header", HEADER_AT, CODE_AT, False)]
    if end > CODE_AT:
        sections.append(section(3, ".rom", CODE_AT, end, True))
    return MdRom(
        format_name="md_rom", arch="m68k_be", endianness="big", sections=tuple(sections),
        entry_point=vectors[1], symbols=_vector_symbols(vectors, end), build_id=build_id,
        binary_id=binary_id, vectors=vectors, header=_header(data), rom=data,
        ssf2_banked=len(data) > LINEAR_LIMIT,
    )  # fmt: skip
