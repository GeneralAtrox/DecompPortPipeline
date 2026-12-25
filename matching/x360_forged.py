"""Xbox 360 objects and programs of a few words, put together by hand: for faults that no compiler
makes, and for places where every word has to be known."""
from __future__ import annotations

import struct
from collections.abc import Callable, Mapping, Sequence

from formats.base import SectionView
from formats.coff_object import parse_coff_object
from formats.coff_ppc import ARCH, MACHINE, halves
from formats.object_unit import ObjectUnit
from formats.xenon_pe import LOAD_BASE, SymbolOverlay, XenonImage
from matching.x360_binding import KnownNames
from matching.x360_unit import ObjectCode
from matching.x360_verify import Verdict, verify_function

TEXT_VA, DATA_VA = LOAD_BASE + 0x10000, LOAD_BASE + 0x20000
ADDR32, REL24, REFHI, REFLO = 2, 6, 16, 17
_PAIR = 18
_TEXT_FLAGS, _DATA_FLAGS = 0x60000020, 0xC0000040

Reloc = tuple[int, int, int]  # (offset, symbol, type)
Symbol = tuple[str, int, int, bool]  # (name, offset, section or 0, whether other files see it)


def words(*values: int) -> bytes:
    return struct.pack(f">{len(values)}I", *values)


def load() -> tuple[int, int]:
    """`lis r11` and the lower half for the start of the data."""
    high, low = halves(DATA_VA)
    return 0x3D600000 | high, low


def forged_object(code: bytes, data: bytes, relocs: Sequence[Reloc], symbols: Sequence[Symbol]) -> bytes:
    """An object with one section of code, which has the relocations, and one of data."""
    rows = b""
    for offset, symbol, kind in relocs:
        rows += struct.pack("<IIH", offset, symbol, kind)
        if kind in (REFHI, REFLO):
            rows += struct.pack("<IIH", offset, 0, _PAIR)
    first = 20 + 2 * 40
    after = first + len(code) + len(rows)
    head = struct.pack("<8s6I2HI", b".text", 0, 0, len(code), first, first + len(code), 0, len(rows) // 10, 0, _TEXT_FLAGS)
    head += struct.pack("<8s6I2HI", b".data", 0, 0, len(data), after, 0, 0, 0, 0, _DATA_FLAGS)
    table, strings = b"", bytearray(4)
    for name, value, section, is_public in symbols:
        kind = 0x20 if section == 1 else 0
        table += struct.pack("<IIIhHBB", 0, len(strings), value, section, kind, 2 if is_public else 3, 0)
        strings += name.encode() + b"\0"
    struct.pack_into("<I", strings, 0, len(strings))
    top = struct.pack("<HHIIIHH", MACHINE, 2, 0, after + len(data), len(symbols), 0, 0)
    return top + head + code + rows + data + table + bytes(strings)


def forged_image(code: bytes, data: bytes) -> XenonImage:
    text = SectionView(1, ".text", TEXT_VA, len(code), 0, code, executable=True, readonly=True)
    values = SectionView(2, ".data", DATA_VA, len(data), 0, data)
    return XenonImage("pe", ARCH, "big", (text, values), effective_image_base=LOAD_BASE)


def judge_forged(
    candidate: bytes, original: tuple[bytes, bytes], names: Mapping[str, int], size: int = 0,
    read: Callable[[ObjectUnit], ObjectCode] = ObjectCode,
) -> Verdict:  # fmt: skip
    """Compare function `f` of an object with the start of the code of a program."""
    image = forged_image(*original)
    known = KnownNames(image, SymbolOverlay(names))
    code = read(parse_coff_object(candidate, "", ""))
    return verify_function(code, "f", image, TEXT_VA, size or len(original[0]), known)
