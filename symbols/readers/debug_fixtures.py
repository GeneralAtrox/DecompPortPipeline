"""Small synthetic debug files and programs, built in memory for the plants and tests."""
from __future__ import annotations

import struct

from formats.base import BinaryImage, SectionView
from symbols.readers.pdb_msf import MAGIC_2, MAGIC_7

CODE_VA, DATA_VA = 0x401000, 0x402000


def _pages(data: bytes, size: int) -> int:
    return (len(data) + size - 1) // size


def build_msf(streams: list[bytes], new: bool, page: int = 1024) -> bytes:
    """An MSF 7.00 (`new`) or 2.00 file holding `streams`."""
    body, placed = [], []
    number = 2  # page 0 is the header, page 1 stands for the free page map
    for stream in streams:
        count = _pages(stream, page)
        placed.append(list(range(number, number + count)))
        body.append(stream.ljust(count * page, b"\0"))
        number += count
    code = "I" if new else "H"
    if new:
        directory = struct.pack(f"<{1 + len(streams)}I", len(streams), *map(len, streams))
    else:
        directory = struct.pack("<HH", len(streams), 0)
        directory += b"".join(struct.pack("<II", len(s), 0) for s in streams)
    for numbers in placed:
        directory += struct.pack(f"<{len(numbers)}{code}", *numbers)
    count = _pages(directory, page)
    root = list(range(number, number + count))
    body.append(directory.ljust(count * page, b"\0"))
    number += count
    if new:
        body.append(struct.pack(f"<{count}I", *root).ljust(page, b"\0"))
        header = MAGIC_7 + struct.pack("<6I", page, 1, number + 1, len(directory), 0, number)
        number += 1
    else:
        header = MAGIC_2 + struct.pack("<IHHII", page, 1, number, len(directory), 0)
        header += struct.pack(f"<{count}H", *root)
    return header.ljust(2 * page, b"\0") + b"".join(body)


def _name(text: str, prefixed: bool) -> bytes:
    raw = text.encode()
    return bytes([len(raw)]) + raw if prefixed else raw + b"\0"


def _record(kind: int, body: bytes) -> bytes:
    body += bytes(-(len(body) + 4) % 4)
    return struct.pack("<HH", len(body) + 2, kind) + body


def build_pdb(new: bool) -> bytes:
    """A structure `Point {int x; int y;}`, one procedure with a local, and one public."""
    st = not new
    member, structure = (0x1405, 0x1005) if st else (0x150D, 0x1505)
    fields = b""
    for name, offset in (("x", 0), ("y", 4)):
        row = struct.pack("<HHIH", member, 3, 0x74, offset) + _name(name, st)
        fields += row + bytes([0xF0 + (-len(row) % 4)] * (-len(row) % 4))
    types = _record(0x1203, fields)
    types += _record(structure, struct.pack("<HHIIIH", 2, 0, 0x1000, 0, 0, 8) + _name("Point", st))
    tpi = struct.pack("<5I", 19961031 if st else 20040203, 56, 0x1000, 0x1002, len(types))
    tpi = tpi.ljust(56, b"\0") + types
    proc = struct.pack("<8IHB", 0, 0, 0, 32, 0, 0, 0x1001, 0x10, 1, 0) + _name("add", st)
    module = struct.pack("<I", 1) + _record(0x100B if st else 0x1110, proc)
    module += _record(0x1006 if st else 0x110B, struct.pack("<iI", -8, 0x1001) + _name("p", st))
    module += _record(0x0006, b"")
    public = struct.pack("<IIH", 2, 0x40, 1) + _name("?sub@@YAHXZ", st)
    publics = _record(0x1009 if st else 0x110E, public)
    info = struct.pack("<I", 0) + bytes(28)
    info += struct.pack("<HHIII", 0, 5, len(module), 0, 0) + bytes(16)
    info += b"a.obj\0a.obj\0"
    info += bytes(-len(info) % 4)
    header = struct.pack("<iIIHHHHHH", -1, 19990903, 1, 0, 0, 0, 0, 4, 0)
    header += struct.pack("<8i", len(info), 0, 0, 0, 0, 0, 0, 0)
    dbi = header.ljust(64, b"\0") + info
    return build_msf([b"", b"", tpi, dbi, publics, module], new)


def build_elf(sections: dict[str, bytes], symbols: tuple[tuple[str, int, int], ...] = ()) -> bytes:
    """A little-endian 32-bit x86 executable with these sections and function symbols."""
    sections = dict(sections)
    if symbols:
        strings, table = b"\0", bytes(16)
        for name, value, size in symbols:
            table += struct.pack("<IIIBBH", len(strings), value, size, 0x12, 0, 0xFFF1)
            strings += name.encode() + b"\0"
        # the symbols sit in the first section given
        table = table[:16] + b"".join(
            table[at : at + 14] + struct.pack("<H", 1) for at in range(16, len(table), 16)
        )
        sections |= {".symtab": table, ".strtab": strings}
    names = ["", *sections, ".shstrtab"]
    text = b"\0".join(n.encode() for n in names) + b"\0"
    offsets, at, body = [], 52, b""
    for name, content in [*sections.items(), (".shstrtab", text)]:
        offsets.append((at, len(content)))
        body += content
        at += len(content)
    headers = bytes(40)
    for number, (name, (offset, size)) in enumerate(zip(names[1:], offsets), 1):
        kind = {".symtab": 2, ".strtab": 3, ".shstrtab": 3}.get(name, 1)
        link = names.index(".strtab") if name == ".symtab" else 0
        entry = 16 if name == ".symtab" else 0
        headers += struct.pack(
            "<10I", text.index(name.encode() + b"\0"), kind, 0, 0, offset, size, link, 0, 1, entry
        )
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    header = ident + struct.pack(
        "<HHIIIIIHHHHHH", 2, 3, 1, 0, 0, at, 0, 52, 0, 0, 40, len(names), len(names) - 1
    )
    return header + body + headers


def dwarf_sections(version: int) -> dict[str, bytes]:
    """One unit holding `int add(int n)` with `n` at frame offset 8."""
    abbrev = bytes([
        1, 0x11, 1, 0x03, 0x08, 0, 0,  # compile unit: name
        2, 0x2E, 1, 0x03, 0x08, 0x11, 0x01, 0x12, 0x01, 0, 0,  # subprogram
        3, 0x05, 0, 0x03, 0x08, 0x49, 0x13, 0x02, 0x0A, 0, 0,  # parameter
        4, 0x24, 0, 0x03, 0x08, 0x0B, 0x0B, 0, 0,  # base type
        0,
    ])  # fmt: skip
    head = struct.pack("<HIB", version, 0, 4)
    unit = b"\x01a.c\0"
    base_at = 4 + len(head) + len(unit)
    base = b"\x04int\0\x04"
    function = b"\x02add\0" + struct.pack("<II", 0x1000, 0x1020)
    function += b"\x03n\0" + struct.pack("<I", base_at) + b"\x02\x91\x08" + b"\0"
    body = head + unit + base + function + b"\0"
    return {".debug_info": struct.pack("<I", len(body)) + body, ".debug_abbrev": abbrev}


def image(code: bytes, data: bytes, arch: str = "x86_32", order: str = "little") -> BinaryImage:
    """A program with code at CODE_VA and read-only data at DATA_VA."""
    text = SectionView(1, ".text", CODE_VA, len(code), 0, code, True, True)
    rdata = SectionView(2, ".rdata", DATA_VA, len(data), 0, data, False, True)
    return BinaryImage("pe", arch, order, (text, rdata))


def rtc_program(count: int = 1, name_at: int = DATA_VA + 0x20, size: int = 16) -> BinaryImage:
    """A function whose `_RTC_CheckStackVars` call names one local, `buf`."""
    code = b"\x55\x8b\xec" + b"\x8d\x15" + struct.pack("<I", DATA_VA) + b"\xe8"
    code += struct.pack("<i", 4) + b"\xc9\xc3\xcc\xcc" + b"\xc3"
    data = struct.pack("<iI", count, DATA_VA + 8) + struct.pack("<iiI", -24, size, name_at)
    return image(code, data.ljust(0x20, b"\0") + b"buf\0")


def msvc_rtti_program(descriptor_pointer: int | None = None) -> BinaryImage:
    """Class `Foo` with one vtable of two slots; a forged pointer replaces the hierarchy's."""
    base = DATA_VA
    name = b".?AVFoo@@\0".ljust(12, b"\0")
    descriptor, locator = base, base + 0x20
    hierarchy, array, record = base + 0x40, base + 0x50, base + 0x60
    table = base + 0x80
    data = bytearray(0x100)
    data[0:20] = struct.pack("<II", 0, 0) + name
    data[0x20:0x34] = struct.pack("<5I", 0, 0, 0, descriptor, hierarchy)
    data[0x40:0x50] = struct.pack("<4I", 0, 0, 1, array)
    forged = record if descriptor_pointer is None else descriptor_pointer
    data[0x50:0x54] = struct.pack("<I", forged)
    data[0x60:0x78] = struct.pack("<IIiiiI", descriptor, 0, 0, -1, 0, 0)
    data[table - base - 4 : table - base + 8] = struct.pack("<III", locator, CODE_VA, CODE_VA + 4)
    return image(b"\xc3" * 16, bytes(data))


def abi_program(itanium: bool) -> BinaryImage:
    """Class `Derived` of `Base`, as Itanium (x86) or MWCC (PowerPC, big-endian) lays it out."""
    order = "<" if itanium else ">"
    data = bytearray(0x100)

    def put(offset: int, *words: int) -> None:
        data[offset : offset + 4 * len(words)] = struct.pack(f"{order}{len(words)}I", *words)

    data[0x01:0x07] = b"4Base\0"
    data[0x09:0x12] = b"7Derived\0"
    base_name, derived_name = DATA_VA + 1, DATA_VA + 9
    if itanium:
        put(0x20, 0x500000, base_name)
        put(0x30, 0x500000, derived_name, DATA_VA + 0x20)
        put(0x50, 0, DATA_VA + 0x30, CODE_VA, CODE_VA + 4)
        return image(b"\xc3" * 16, bytes(data))
    data[0x80:0x8D] = b"Base\0Derived\0"
    put(0x20, DATA_VA + 0x80, 0)
    put(0x30, DATA_VA + 0x85, DATA_VA + 0x40)
    put(0x40, DATA_VA + 0x20, 0, 0, 0)
    put(0x50, DATA_VA + 0x30, 0, CODE_VA, CODE_VA + 4)
    return image(b"\x4e\x80\x00\x20" * 4, bytes(data), "ppc_32_be", "big")
