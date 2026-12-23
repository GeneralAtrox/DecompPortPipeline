"""PEF, Mach-O, .xbe and .xex loaders, on built files and on the real BW1M119 program."""
from __future__ import annotations

import os
import struct
from pathlib import Path

import pytest

from arch import get_adapter
from core.cleanroom import assert_clean_room_path
from formats.apple import fat_slices, is_macho, is_pef, parse_macho, parse_pef, read_pef
from formats.apple_pef import CLASS_TVECTOR, LOAD_BASE, unpack_pidata
from formats.apple_traceback import traceback_functions
from formats.base import FormatError
from formats.xbox_xbe_xex import XexUnsupportedError, parse_xbe, parse_xex, read_xbe, read_xex

BLR, NOP = 0x4E800020, 0x60000000


def patched(data: bytes, offset: int, value: bytes) -> bytes:
    return data[:offset] + value + data[offset + len(value) :]


def traceback(name: str, back: int) -> bytes:
    table = struct.pack(">I8BIH", 0, 0, 9, 0x20, 0x41, 0, 0, 0, 0, back, len(name))
    table += name.encode()
    return table + bytes(-len(table) % 4)


def build_pef() -> bytes:
    code = struct.pack(">II", NOP, BLR) + traceback(".Start__Fv", 8)
    second = len(code)
    code += struct.pack(">I", BLR) + traceback(".Other__5ThingFv", 4)
    # Zero run of 8, then a block of 8: the transition vector of `Other`, which is the entry.
    pidata = bytes([0x08, 0x28]) + struct.pack(">II", second, 0)
    strings = b"InterfaceLib\0NewPtr\0"
    export_name = len(strings)
    strings += b"Other__5ThingFv"
    hash_at = 56 + 24 + 4 + len(strings)
    loader = struct.pack(">iIiIiI8I", 1, 8, -1, 0, -1, 0, 1, 1, 0, 0, 84, hash_at, 0, 1)
    loader += struct.pack(">5I4x", 0, 0, 7, 1, 0) + struct.pack(">I", 2 << 24 | 13) + strings
    loader += struct.pack(">IHH", 1 << 18, len("Other__5ThingFv"), 0)
    loader += struct.pack(">IIh", 2 << 24 | export_name, 8, 1)
    bodies = [(0, code, len(code)), (2, pidata, 16), (4, loader, 0)]
    offset = 40 + 28 * len(bodies)
    header = b"Joy!peffpwpc" + struct.pack(">5IHHI", 1, 0, 0, 0, 0, 3, 2, 0)
    rows = b""
    for kind, body, size in bodies:
        unpacked = size if kind != 4 else 0
        total = size + 16 if kind == 2 else unpacked
        rows += struct.pack(">iIIIIIBBBB", -1, 0, total, unpacked, len(body), offset, kind, 1, 4, 0)
        offset += len(body)
    return header + rows + b"".join(body for _, body, _ in bodies)


def build_macho(cputype: int = 0x0100000C, endian: str = "<") -> bytes:
    """A 64-bit program with one code section, a zero-filled one and three symbols."""
    text_at, symbols_at = 0x400, 0x500
    names = b"\0_main\0_helper\0_printf\0"

    def pack(layout: str, *values) -> bytes:
        return struct.pack(endian + layout, *values)

    def section(name: bytes, va: int, size: int, offset: int, flags: int) -> bytes:
        return pack("16s16sQQ8I", name, b"__TEXT", va, size, offset, 2, 0, 0, flags, 0, 0, 0)

    text = section(b"__text", 0x100000400, 32, text_at, 0x80000400)
    zeros = section(b"__bss", 0x100000800, 64, 0, 1)
    segment = pack("II16s4Q4I", 0x19, 72 + 160, b"__TEXT", 0x100000000, 0x1000, 0, 0x600, 5, 5, 2, 0)
    table = pack("6I", 2, 24, symbols_at, 3, symbols_at + 48, len(names))
    entry = pack("IIQQ", 0x80000028, 24, text_at, 0)
    commands = segment + text + zeros + table + entry
    header = pack("8I", 0xFEEDFACF, cputype, 0, 2, 3, len(commands), 0, 0)
    symbols = pack("IBBHQ", 1, 0x0F, 1, 0, 0x100000400)
    symbols += pack("IBBHQ", 7, 0x0E, 1, 0, 0x100000410) + pack("IBBHQ", 15, 1, 0, 0, 0)
    data = (header + commands).ljust(text_at, b"\0")
    data += bytes(range(32))
    return data.ljust(symbols_at, b"\0") + symbols + names


def build_fat(*members: tuple[int, bytes]) -> bytes:
    data = struct.pack(">II", 0xCAFEBABE, len(members))
    offset, bodies = 0x1000, b""
    for cputype, body in members:
        data += struct.pack(">5I", cputype, 0, offset + len(bodies), len(body), 12)
        bodies += body.ljust(-(-len(body) // 0x1000) * 0x1000, b"\0")
    return data.ljust(offset, b"\0") + bodies


def build_xbe(entry_key: int = 0xA8FC57AB, thunk_key: int = 0x5B6D40B6) -> bytes:
    base = 0x10000
    header = bytearray(0x1000)
    header[:4] = b"XBEH"
    struct.pack_into("<3I", header, 0x104, base, 0x1000, 0x4000)
    struct.pack_into("<3I", header, 0x118, base + 0x200, 2, base + 0x300)
    struct.pack_into("<I", header, 0x128, (base + 0x1004) ^ entry_key)
    struct.pack_into("<I", header, 0x158, (base + 0x2000) ^ thunk_key)
    struct.pack_into("<3I", header, 0x200, 0x1D0, 0, 0x4D530064)
    header[0x20C:0x214] = "Halo".encode("utf-16-le")
    struct.pack_into("<6I", header, 0x300, 0x4, base + 0x1000, 0x10, 0x1000, 0x10, base + 0x400)
    struct.pack_into("<6I", header, 0x338, 0x1, base + 0x2000, 0x40, 0x2000, 0x10, base + 0x408)
    header[0x400:0x40E] = b".text\0\0\0.data\0"
    code = b"\x55\x8b\xec\x33\xc0\x5d\xc3".ljust(0x10, b"\xcc")
    return bytes(header) + code.ljust(0x1000, b"\0") + b"D" * 0x10


def build_xex(compression: int = 1, encryption: int = 0) -> bytes:
    """A PowerPC PE with one code section; "basic" compression removes the zeros before it."""
    head = bytearray(0x200)
    head[:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 0x80)
    struct.pack_into("<4sHH12xH2x", head, 0x80, b"PE\0\0", 0x1F2, 1, 0)
    struct.pack_into("<8s6I2HI", head, 0x98, b".text", 8, 0x1000, 8, 0x200, 0, 0, 0, 0, 0x60000020)
    code = struct.pack(">II", NOP, BLR)
    if compression == 1:
        layout = struct.pack(">IHH4I", 24, encryption, 1, len(head), 0x1000 - len(head), 8, 0)
        program = bytes(head) + code
    else:
        layout = struct.pack(">IHH", 8, encryption, compression)
        program = bytes(head).ljust(0x1000, b"\0") + code
    names = b"xboxkrnl.exe\0\0\0\0"
    library = struct.pack(">I20x3IHHI", 44, 1, 2, 2, 0, 1, 0x82001000)
    imports = struct.pack(">III", 12 + len(names) + 44, len(names), 1) + names + library
    pe_name = struct.pack(">I", 16) + b"game.exe\0\0\0\0"
    blocks = [(0x3FF, layout), (0x103FF, imports), (0x183FF, pe_name)]
    inline = [(0x10100, 0x82001000), (0x10201, 0x82000000)]
    at = 0x18 + 8 * (len(blocks) + len(inline))
    table, bodies = b"", b""
    for key, body in blocks:
        table += struct.pack(">II", key, at + len(bodies))
        bodies += body
    table += b"".join(struct.pack(">II", *pair) for pair in inline)
    security_at = at + len(bodies)
    security = struct.pack(">II", 0x184, 0x2000).ljust(0x110, b"\0")
    security += struct.pack(">I", 0x82000000)
    pe_offset = security_at + len(security)
    header = b"XEX2" + struct.pack(">5I", 1, pe_offset, 0, security_at, len(blocks) + len(inline))
    return header + table + bodies + security + program


def test_pef_traceback_exports_and_pidata():
    data = build_pef()
    assert is_pef(data)
    image = parse_pef(data, "built")
    code, data_section = image.sections
    assert (image.arch, image.endianness, code.va) == ("ppc_32_be", "big", LOAD_BASE)
    assert code.executable and not data_section.executable
    assert data_section.va >= code.va + code.size
    found = {s.name: s for s in image.symbols}
    start, other = found[".Start__Fv"], found[".Other__5ThingFv"]
    assert (start.va, start.size) == (LOAD_BASE, 8) and other.size == 4
    assert image.entry_point == other.va
    export = found["Other__5ThingFv"]
    assert (export.va, export.size) == (data_section.va + 8, 8)
    assert image.read_va(export.va, 4) == struct.pack(">I", other.offset)
    assert found["NewPtr"].storage_class == "import"
    loader = read_pef(data).loader
    assert loader.libraries[0].name == loader.imports[0].library == "InterfaceLib"
    record = image.slice_va(other.va, other.size, other.name)
    assert record.size == 4 and record.relocs == ()


def test_pidata_opcodes():
    assert unpack_pidata(bytes([0x02, 0x22, 1, 2]), 4) == bytes([0, 0, 1, 2])
    assert unpack_pidata(bytes([0x42, 2, 7, 8]), 6) == bytes([7, 8] * 3)
    assert unpack_pidata(bytes([0x61, 1, 2, 9, 5, 6]), 5) == bytes([9, 5, 9, 6, 9])
    assert unpack_pidata(bytes([0x81, 1, 2, 5, 6]), 5) == bytes([0, 5, 0, 6, 0])


def test_macho_thin_and_universal():
    image = parse_macho(build_macho(), "built")
    assert (image.arch, image.endianness) == ("arm_64_le", "little")
    assert image.entry_point == 0x100000400
    found = {s.name: s for s in image.symbols}
    assert (found["_main"].size, found["_helper"].size) == (16, 16)
    assert found["_main"].is_function and found["_printf"].storage_class == "undefined"
    assert image.sections[1].bss and image.read_va(0x100000800, 4) == bytes(4)
    assert image.read_va(0x100000410, 2) == bytes([16, 17])
    fat = build_fat((0x0100000C, build_macho()), (0x01000007, build_macho(0x01000007) + b"\0"))
    assert is_macho(fat) and [s.arch for s in fat_slices(fat)] == ["arm_64_le", "x86_64"]
    assert parse_macho(fat).arch == "x86_64"
    assert parse_macho(fat, arch="arm_64_le").arch == "arm_64_le"
    with pytest.raises(FormatError, match="no member"):
        parse_macho(fat, arch="ppc_32_be")
    big = parse_macho(build_macho(0x01000012, ">"))
    assert (big.arch, big.endianness) == ("ppc_64_be", "big")


@pytest.mark.parametrize(
    "kind, keys",
    [("retail", (0xA8FC57AB, 0x5B6D40B6)), ("debug", (0x94859D4B, 0xEFB1F152))],
)
def test_xbe_keys_and_sections(kind, keys):
    data = build_xbe(*keys)
    metadata = read_xbe(data)
    assert (metadata.key_kind, metadata.entry_point) == (kind, 0x11004)
    assert (metadata.kernel_thunk_address, metadata.title_name) == (0x12000, "Halo")
    assert metadata.title_id == 0x4D530064
    image = parse_xbe(data, "built")
    text, writable = image.sections
    assert (image.arch, text.name, writable.name) == ("x86_32", ".text", ".data")
    assert text.executable and text.readonly and not writable.readonly
    assert image.read_va(0x11000, 3) == b"\x55\x8b\xec"
    assert image.read_va(0x1200E, 4) == b"DD\0\0"  # past the raw bytes it is zero


@pytest.mark.parametrize("compression", [0, 1])
def test_xex_headers_and_program(compression):
    data = build_xex(compression)
    metadata = read_xex(data)
    assert (metadata.image_base, metadata.entry_point) == (0x82000000, 0x82001000)
    assert (metadata.original_name, metadata.encrypted) == ("game.exe", False)
    library = metadata.libraries[0]
    assert (library.name, library.records) == ("xboxkrnl.exe", (0x82001000,))
    image = parse_xex(data, "built")
    assert (image.arch, image.format_name) == ("ppc_xenon_be", "xbox_xex")
    code = image.read_va(image.entry_point, 8)
    assert [i.mnemonic for i in get_adapter(image.arch).disasm(code)] == ["nop", "blr"]


@pytest.mark.parametrize("compression, encryption", [(1, 1), (2, 0)])
def test_xex_protected_programs_keep_their_metadata(compression, encryption):
    data = build_xex(compression, encryption)
    assert read_xex(data).encrypted == bool(encryption)
    with pytest.raises(XexUnsupportedError) as caught:
        parse_xex(data)
    assert caught.value.metadata.original_name == "game.exe"


PEF, MACHO, XBE, XEX = build_pef(), build_macho(), build_xbe(), build_xex()
FAT = build_fat((0x0100000C, MACHO))
_HUGE = b"\x7f\xff\xff\xf0"
DAMAGED = {
    "pef-truncated": (parse_pef, PEF[:60]),
    "pef-magic": (parse_pef, b"Joy?" + PEF[4:]),
    "pef-section-outside": (parse_pef, patched(PEF, 40 + 20, _HUGE)),
    "pef-pattern-overflow": (parse_pef, patched(PEF, 40 + 28 + 12, struct.pack(">I", 8))),
    "macho-truncated": (parse_macho, MACHO[:40]),
    "macho-magic": (parse_macho, b"\0\0\0\0" + MACHO[4:]),
    "macho-section-outside": (parse_macho, patched(MACHO, 32 + 72 + 48, b"\xf0\xff\xff\x7f")),
    "macho-command-size": (parse_macho, patched(MACHO, 36, bytes(4))),
    "macho-object": (parse_macho, patched(MACHO, 12, struct.pack("<I", 1))),
    "fat-count": (parse_macho, patched(FAT, 4, struct.pack(">I", 9))),
    "fat-no-members": (parse_macho, patched(FAT, 4, bytes(4))),
    "fat-member-outside": (parse_macho, patched(FAT, 16, _HUGE)),
    "xbe-truncated": (parse_xbe, XBE[:0x100]),
    "xbe-magic": (parse_xbe, b"XBEX" + XBE[4:]),
    "xbe-section-outside": (parse_xbe, patched(XBE, 0x30C, struct.pack("<I", 0x7FFFFFF0))),
    "xbe-section-count": (parse_xbe, patched(XBE, 0x11C, struct.pack("<I", 0x10000))),
    "xbe-entry": (parse_xbe, patched(XBE, 0x128, bytes(4))),
    "xex-truncated": (parse_xex, XEX[:0x20]),
    "xex-magic": (parse_xex, b"XEX1" + XEX[4:]),
    "xex-header-outside": (parse_xex, patched(XEX, 0x18 + 4, _HUGE)),
    "xex-program-truncated": (parse_xex, XEX[:-4]),
}


@pytest.mark.plant
@pytest.mark.parametrize("parser, data", DAMAGED.values(), ids=DAMAGED)
def test_damaged_files_are_refused(parser, data):
    with pytest.raises(FormatError):
        parser(data)


@pytest.mark.plant
def test_false_traceback_tables_are_ignored():
    good = struct.pack(">I", BLR) + traceback(".F", 4)
    assert [f.name for f in traceback_functions(good)] == [".F"]
    reaching_back = good + struct.pack(">I", BLR) + traceback(".G", len(good) + 4)
    assert [f.name for f in traceback_functions(reaching_back)] == [".F"]
    assert traceback_functions(good[:-4]) == []  # the name is cut off
    assert traceback_functions(patched(good, 8, b"\x01")) == []  # unknown version


BW1 = Path(os.environ.get("BW1_MAC_BINARY", r"D:\bw1-decomp\orig\BW1M119\Black & White"))


@pytest.mark.skipif(not BW1.is_file(), reason="BW1M119 is not on this machine")
def test_real_bw1m119():
    data = assert_clean_room_path(BW1).read_bytes()
    image = parse_pef(data, BW1.name, "BW1M119")
    code = image.sections[0]
    assert code.executable and code.name == ".code0" and code.size > 0x600000
    functions = [s for s in image.symbols if s.is_function and s.section == code.name]
    assert len(functions) > 20_000
    loader = read_pef(data).loader
    assert len(loader.exports) > 2_000 and len(loader.imports) > 1_000
    # Addresses and sizes as decomp-toolkit lists them for this file.
    at = {s.va: s for s in functions}
    first = at[0x01000000]
    assert (first.name, first.size) == (".ClearDoubleClicked__15GInterfaceFlagsFv", 0x14)
    found = at[0x01000050]
    assert (found.name, found.size) == (".InsideExclusion__15CameraExclusionF7LHPoint", 0x128)
    # Every exported transition vector points at the function that has its name.
    vectors = [e for e in loader.exports if e.symbol_class == CLASS_TVECTOR]
    data_va = image.sections[1].va
    for export in vectors:
        target = code.va + int.from_bytes(image.read_va(data_va + export.value, 4), "big")
        assert at[target].name == "." + export.name
    assert len(vectors) > 2_000
    record = image.slice_va(found.va, found.size, found.name)
    insns = get_adapter(image.arch).disasm(image.read_va(record.va, record.size), record.va)
    assert len(insns) == found.size // 4
    assert insns[0].mnemonic == "mflr" and any(i.mnemonic == "blr" for i in insns)
    assert not [i for i in insns if i.mnemonic.startswith(".")]
    compare = [i for i in insns if i.raw_bytes.hex() == "fc010040"]
    assert compare and {(i.mnemonic, i.op_str) for i in compare} == {("fcmpo", "cr0, f1, f0")}
