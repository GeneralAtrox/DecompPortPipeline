"""Xbox 360 objects and programs of a few words, put together by hand: for faults that no compiler
makes, and for places where every word has to be known."""
from __future__ import annotations

import struct
from collections.abc import Callable, Mapping, Sequence

from formats.base import SectionView
from formats.coff_object import parse_coff_object
from formats.coff_ppc import ARCH, MACHINE, halves
from formats.object_unit import ObjectUnit
from formats.xenon_pe import LOAD_BASE, SymbolOverlay, XenonImage, parse_xenon_pe
from matching.x360_binding import INSTRUCTION, KnownNames
from matching.x360_unit import LinkedCode, ObjectCode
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


def forged_object(
    code: bytes, data: bytes, relocs: Sequence[Reloc], symbols: Sequence[Symbol], *, pdata: bool = False
) -> bytes:
    """Code and either plain data or an unwind record pointing at the first symbol."""
    rows = b""
    for offset, symbol, kind in relocs:
        rows += struct.pack("<IIH", offset, symbol, kind)
        if kind in (REFHI, REFLO):
            rows += struct.pack("<IIH", offset, 0, _PAIR)
    first = 20 + 2 * 40
    after = first + len(code) + len(rows)
    head = struct.pack("<8s6I2HI", b".text", 0, 0, len(code), first, first + len(code), 0, len(rows) // 10, 0, _TEXT_FLAGS)
    name, sites = (b".pdata", struct.pack("<IIH", 0, 0, ADDR32)) if pdata else (b".data", b"")
    at = after + len(data) if sites else 0
    head += struct.pack("<8s6I2HI", name, 0, 0, len(data), after, at, 0, len(sites) // 10, 0, _DATA_FLAGS)
    table, strings = b"", bytearray(4)
    for name, value, section, is_public in symbols:
        kind = 0x20 if section == 1 else 0
        table += struct.pack("<IIIhHBB", 0, len(strings), value, section, kind, 2 if is_public else 3, 0)
        strings += name.encode() + b"\0"
    struct.pack_into("<I", strings, 0, len(strings))
    top = struct.pack("<HHIIIHH", MACHINE, 2, 0, after + len(data) + len(sites), len(symbols), 0, 0)
    return top + head + code + rows + data + sites + table + bytes(strings)


def forged_image(code: bytes, data: bytes) -> XenonImage:
    text = SectionView(1, ".text", TEXT_VA, len(code), 0, code, executable=True, readonly=True)
    values = SectionView(2, ".data", DATA_VA, len(data), 0, data)
    return XenonImage("pe", ARCH, "big", (text, values), effective_image_base=LOAD_BASE)


BODY = words(0x38600007, 0x4E800020)  # li r3,7 / blr
BODY_VA = LOAD_BASE + 0x200
_INFO = 0x40000200  # two words, regardless of how much of the candidate survives


def forged_pe(code: bytes = BODY, product: int = 171, count: int = 1) -> bytes:
    """A memory-layout PE with one Rich record and a fixed two-word unwind record."""
    head = bytearray(0x200)
    head[:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 0x100)
    tool = product << 16 | 11886
    # Only M and Z contribute in this DOS stub. The fixtures use counts of zero or one.
    key = 0x80 + ord("M") + 2 * ord("Z") + (tool << count)
    struct.pack_into("<6I4sI", head, 0x80, 0x536E6144 ^ key, key, key, key, tool ^ key, count ^ key, b"Rich", key)
    struct.pack_into("<4sHH12xH2x", head, 0x100, b"PE\0\0", MACHINE, 2, 32)
    struct.pack_into("<I", head, 0x100 + 24 + 28, LOAD_BASE)
    for at, name, rva, size, flags in (
        (0x138, b".text", 0x200, len(code), _TEXT_FLAGS), (0x160, b".pdata", 0x300, 8, _DATA_FLAGS)
    ):
        struct.pack_into("<8s6I2HI", head, at, name, size, rva, size, rva, 0, 0, 0, 0, flags)
    return bytes(head) + code.ljust(0x100, b"\0") + words(BODY_VA, _INFO)


def wrap_xex(pe: bytes, basic: bool) -> bytes:
    """Basic storage leaves out a run of zeros before DanS, as well as the gap before .pdata."""
    head = bytearray(0x180)
    struct.pack_into(">4s7I", head, 0, b"XEX2", 1, len(head), 0, 0x60, 1, 0x3FF, 0x20)
    struct.pack_into(">II", head, 0x60, 0x114, len(pe))
    struct.pack_into(">I", head, 0x170, LOAD_BASE)
    if basic:
        struct.pack_into(">IHH6I", head, 0x20, 32, 0, 1, 0x40, 0x40, 0x188, 0xF8, 8, 0)
        return bytes(head) + pe[:0x40] + pe[0x80:0x208] + pe[0x300:]
    struct.pack_into(">IHH", head, 0x20, 8, 0, 0)
    return bytes(head) + pe


def body_candidate(code: bytes, linked: bool) -> LinkedCode | ObjectCode:
    obj = forged_object(code, words(0, _INFO), (), [("f", 0, 1, True)], pdata=True)
    unit = parse_coff_object(obj, "", "")
    map_text = f" 0001:00000000 f {BODY_VA:08x} f unit.obj"
    return LinkedCode(forged_pe(code), map_text, unit) if linked else ObjectCode(unit)


def body_verdict(code: bytes, linked: bool, size: int = len(BODY)) -> Verdict:
    return verify_function(body_candidate(code, linked), "f", parse_xenon_pe(forged_pe()), BODY_VA, size)


def body_faults():
    for linked in (False, True):
        mode = "LTCG" if linked else "COFF"
        for label, code in (("missing", BODY[:-4]), ("zero", BODY[:-4] + bytes(4)), ("partial", BODY[:-1])):
            yield "F69", f"{mode} {label}", {INSTRUCTION}, body_verdict(code, linked).kinds


def judge_forged(
    candidate: bytes, original: tuple[bytes, bytes], names: Mapping[str, int], size: int = 0,
    read: Callable[[ObjectUnit], ObjectCode] = ObjectCode,
) -> Verdict:  # fmt: skip
    """Compare function `f` of an object with the start of the code of a program."""
    image = forged_image(*original)
    known = KnownNames(image, SymbolOverlay(names))
    code = read(parse_coff_object(candidate, "", ""))
    return verify_function(code, "f", image, TEXT_VA, size or len(original[0]), known)
