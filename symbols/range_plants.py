"""Programs whose sections say too little of what is code, for `dp.py onboard --plant`: data that
must not pass for code or for constants, and known functions that must not get lost without a
word."""
from __future__ import annotations

import struct
from collections.abc import Collection
from dataclasses import dataclass, replace
from types import SimpleNamespace

from formats.base import BinaryImage, FormatError, SectionView, SymbolDef
from formats.coff_object import parse_coff_object
from formats.coff_ppc import ARCH as XENON
from formats.pe_coff import parse_pe
from formats.xenon_pdata import parse_pdata
from formats.xenon_pe import XenonImage
from symbols.function_ranges import LostFunctionsError, function_ranges
from symbols.function_starts import find_starts, fixed_registers, flat_image
from symbols.plant_report import PlantReport, judge_plants

BASE, TEXT_VA, RDATA_VA, DATA_VA = 0x400000, 0x401000, 0x402000, 0x403000
CODE_FLAGS, RDATA_FLAGS, DATA_FLAGS = 0x60000020, 0x40000040, 0xC0000040
UNFLAGGED = DATA_FLAGS  # what a dump of a SafeDisc program gives to every section
FUNCTION = b"\x55\x8b\xec\xb8\x01\0\0\0\x5d\xc3"
SIZES = {TEXT_VA + 0x10 * index: len(FUNCTION) for index in range(4)}
LABEL = 3  # an instruction in the middle of each function begins here
_CODE = FUNCTION.ljust(0x10, b"\xcc") * len(SIZES)


@dataclass(frozen=True)
class Section:
    name: str
    va: int
    flags: int
    data: bytes = bytes(range(64))
    is_stored: bool = True


def pe_program(sections: list[Section], entry: int | None = TEXT_VA) -> bytes:
    """An x86-32 program. Without an entry point it is like a DLL that only holds resources."""
    table, body = b"", b""
    for section in sections:
        raw = section.data.ljust(0x200, b"\0") if section.is_stored else b""
        table += struct.pack(
            "<8sIIIIIIHHI", section.name.encode(), len(section.data), section.va - BASE,
            len(raw), 0x400 + len(body) if raw else 0, 0, 0, 0, 0, section.flags,
        )  # fmt: skip
        body += raw
    start = entry - BASE if entry else 0
    optional = struct.pack("<HBB6I", 0x10B, 6, 0, 0, 0, 0, start, 0x1000, 0x2000)
    optional += struct.pack("<3I6HI", BASE, 0x1000, 0x200, *[4, 0] * 3, 0)
    optional += struct.pack("<3I2H6I", 0x10000, 0x400, 0, 3, 0, 0, 0, 0, 0, 0, 16) + bytes(128)
    coff = struct.pack("<HHIIIHH", 0x14C, len(sections), 0, 0, 0, len(optional), 0x102)
    head = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0"
    return (head + coff + optional + table).ljust(0x400, b"\0") + body


def program(
    text: int = UNFLAGGED, name: str = ".text", entry: int | None = TEXT_VA,
    extra: int | None = None,
) -> bytes:
    """Four functions, then data. `extra` are the flags of one more section, behind these."""
    rdata, data = (RDATA_FLAGS, DATA_FLAGS) if text != UNFLAGGED else (UNFLAGGED, UNFLAGGED)
    sections = [
        Section(name, TEXT_VA, text, _CODE),
        Section(".rdata", RDATA_VA, rdata),
        Section(".data", DATA_VA, data),
    ]
    if extra is not None:
        sections.append(Section("stub", DATA_VA + 0x1000, extra, _CODE))
    return pe_program(sections, entry)


def resources() -> bytes:
    """A DLL without code or an entry point."""
    names = {".rdata": RDATA_VA, ".data": DATA_VA, ".rsrc": DATA_VA + 0x1000}
    return pe_program([Section(name, va, UNFLAGGED) for name, va in names.items()], None)


def _code(data: bytes) -> list[str]:
    return [section.name for section in parse_pe(data).sections if section.executable]


def _read_only(data: bytes) -> list[str]:
    return [section.name for section in parse_pe(data).sections if section.readonly]


def _with_symbols(data: bytes) -> BinaryImage:
    """The program with the four functions in a symbol table of its own."""
    image = parse_pe(data)
    home = next(section for section in image.sections if section.va == TEXT_VA)
    return replace(image, symbols=tuple(
        SymbolDef(f"f{va:x}", home.name, home.index, va - home.va, va, size, "external", True)
        for va, size in SIZES.items()
    ))  # fmt: skip


def _reads(
    data: bytes | BinaryImage, sizes: dict[int, int] = SIZES, unsized: Collection[int] = ()
) -> bool:
    """Whether the four functions come out, each with its size, and nothing else."""
    image = parse_pe(data) if isinstance(data, bytes) else data
    try:
        return dict(function_ranges(image, sizes, unsized)) == SIZES
    except LostFunctionsError:
        return False


def _is_silent(
    data: bytes | BinaryImage, sizes: dict[int, int] = SIZES, unsized: Collection[int] = ()
) -> bool:
    image = parse_pe(data) if isinstance(data, bytes) else data
    try:
        function_ranges(image, sizes, unsized)
    except LostFunctionsError:
        return False
    return True


def _xenon() -> XenonImage:
    # A leading leaf calls into the first record. Its early blr, inline table (a fake
    # call into the following leaf), SDA lookalike and final nop are all inside it.
    words = (
        0x4800000D, 0x4E800020,
        0x4E800020, 0x4800001D, 0x3C408000, 0x60421000, 0x3DA08000, 0x61AD2000, 0x60000000,
        0x38600001, 0x4E800020, 0x38600002, 0x4E800020,
        0x4E800020, 0x4800000D,  # handler and data
        0x4E800020, 0x60000000,
        0x38600003, 0x4E800020,
    )
    code = struct.pack(f">{len(words)}I", *words)
    section = SectionView(1, ".text", TEXT_VA, len(code), 0, code, executable=True)
    table = parse_pdata(struct.pack(">4I", TEXT_VA + 8, 0x40000700, TEXT_VA + 60, 0xC0000200))
    return XenonImage("pe", XENON, "big", (section,), TEXT_VA, pdata=table)


def _reloc_block(data: bytes) -> BinaryImage:
    pe = bytearray(pe_program([Section(".text", TEXT_VA, CODE_FLAGS, _CODE),
                               Section(".reloc", RDATA_VA, RDATA_FLAGS, data)]))
    struct.pack_into("<II", pe, 0x40 + 24 + 96 + 5 * 8, RDATA_VA - BASE, len(data))
    return parse_pe(bytes(pe))


def _extended(table: bytes) -> None:
    head = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0, 0)
    section = struct.pack("<8s6I2HI", b".text", 0, 0, 0, 0, 60, 0, 0xFFFF, 0, CODE_FLAGS | 0x01000000)
    parse_coff_object(head + section + table)


def _accepted(parse, table: bytes) -> bool:
    try:
        parse(table)
    except FormatError:
        return False
    return True


def _sh4_offsets(*words: int, base: int = 0x8C010000) -> set[int]:
    code = struct.pack(f"<{len(words)}H", *words)
    return {va - base for va in find_starts(flat_image(code, base, "sh4", "plant"))}


def run_range_plants() -> PlantReport:
    from core.onboard.symbols import _Unifier

    image = _xenon()
    expected = {TEXT_VA + at: size for at, size in ((0, 8), (8, 28), (36, 8), (44, 8), (60, 8), (68, 8))}
    labels_in_pdata = {TEXT_VA + at: 4 for at in (8, 12, 52, 56, 64)}
    unifier = _Unifier(None)
    registers = [unifier.analysis(SimpleNamespace(key=arch, image=replace(image, arch=arch)))[1]
                 for arch in (XENON, "ppc_32_xenon")]
    unstored = [Section(".text", TEXT_VA, UNFLAGGED, is_stored=False)]
    unstored_rdata = [*unstored, Section(".rdata", RDATA_VA, UNFLAGGED, is_stored=False)]
    plain, beside = program(name="plain", entry=None), program(extra=CODE_FLAGS)
    stub = DATA_VA + 0x1000
    labels = [va + LABEL for va in SIZES]
    ret, nop, pr, r8 = 0x000B, 0x0009, 0x4F22, 0x2F86
    faults = {
        "SH-4 mov.l pool saves": bool(_sh4_offsets(0xD001, ret, nop, 0, pr, r8, ret, nop)),
        "SH-4 mov.w pool saves": bool(_sh4_offsets(0x9002, 0x9102, ret, nop, pr, r8, ret, nop)),
        "SH-4 mova pool saves": bool(_sh4_offsets(0xC701, nop, ret, nop, pr, r8, ret, nop)),
        "SH-4 bsr in pool": bool(_sh4_offsets(0xD001, nop, ret, nop, 0xB002, 0, nop, nop, pr, ret, nop)),
        "SH-4 bsr in alignment fill": bool(_sh4_offsets(0xD001, ret, nop, 0xB003, 0, 0, nop, nop, pr, ret, nop)),
        "SH-4 bra around inline pool": bool(_sh4_offsets(0xD001, 0xA003, nop, 0, pr, r8, pr, r8, ret, nop)),
        "SH-4 pool reached by back edge": _sh4_offsets(
            0xA002, nop, 0xD002, nop, 0x4110, 0x8BFB, ret, nop, pr, r8, pr, r8, ret, nop
        ) != {20},
        "SH-4 back edge in a newly found literal": _sh4_offsets(
            0xA002, nop, 0xD003, 0xD002, 0x4110, 0x8BFC, ret, nop, 0xAFF8, nop, pr, r8, ret, nop
        ) != {20},
        "SH-4 fill before backward call target": any(
            _sh4_offsets(0x9002, ret, nop, 0, 0x1234, fill, pr, r8, ret, nop, 0xBFFA, nop) != {12}
            for fill in (0xA000, 0xB000, pr, nop)
        ),
        "SH-4 backward call to aligned data": bool(_sh4_offsets(
            0x9002, ret, nop, 0, 0x1234, 0x8C31, 0x0020, 0xBFFD, nop
        )),
        "SH-4 mova table read in return slot": any(
            _sh4_offsets(0xC701, a, ret, b, 0x1234, 0x5678, pr, r8, pr, r8, ret, nop) != {16}
            for a, b in ((0x6106, 0x6002), (0x6102, 0x5001))
        ),
        "SH-4 fill after short literal": any(
            _sh4_offsets(0xD001, 0x9103, ret, nop, 16, 0x8C01, 0x1234, fill, pr, r8, ret, nop) != {16}
            for fill in (0xB000, 0xA000, pr, nop)
        ),
        "SH-4 pointer to leading nop": _sh4_offsets(
            0xD001, nop, ret, nop, 12, 0x8C01, nop, 0xE001, ret, nop
        ) != {12},
        "SH-4 bsr to leading nop": _sh4_offsets(0xB004, nop, ret, nop, 0, 0, nop, 0xE001, ret, nop) != {12},
        "SH-4 second mova literal": any(
            _sh4_offsets(0xC702, a, b, 0x301C, ret, nop, 0x1234, 0x5678, pr, r8, pr, r8, ret, nop) != {20}
            for a, b in ((0x6106, 0x6002), (0x6102, 0x5001))
        ),
        "Xenon SDA scan": any(value is not None for value in registers),
        "Xenon split or shortened record": dict(function_ranges(image, labels_in_pdata)) != expected,
        "Xenon false leaf or exception header": find_starts(image) != set(expected),
        **{f"bad PE relocation block {i}": _accepted(_reloc_block, table) for i, table in enumerate((
            bytes(7), bytes(8), struct.pack("<II", 0, 6), struct.pack("<IIx", 0, 9),
            struct.pack("<II", 0, 10), struct.pack("<4I", 0, 8, 0, 10),
        ))},
        **{f"bad extended COFF table {i}": _accepted(_extended, table) for i, table in enumerate((
            bytes(2), struct.pack("<I", 1), bytes(10), struct.pack("<I6x", 2),
        ))},
        "resources that pass for code": bool(_code(resources())),
        "an entry point in .data that makes it code": bool(_code(program(name="a", entry=DATA_VA))),
        "an entry point in .rdata that makes it code": bool(
            _code(program(name="a", entry=RDATA_VA))
        ),
        "an entry point in .DATA that makes it code": bool(_code(program(name=".DATA"))),
        "an entry point outside every section": bool(_code(program(name="a", entry=BASE + 0x9000))),
        "a .text without bytes that passes for code": bool(_code(pe_program(unstored))),
        "a .text of data beside code that is flagged": ".text" in _code(program(extra=CODE_FLAGS)),
        "a .TEXT of data beside code that is flagged": ".TEXT" in _code(
            program(name=".TEXT", extra=CODE_FLAGS)
        ),
        "variables of a dump that pass for constants": ".data" in _read_only(program()),
        "a section of a dump that passes for constants": "stub" in _read_only(
            program(extra=UNFLAGGED)
        ),
        "a .rdata without bytes that passes for constants": bool(
            _read_only(pe_program(unstored_rdata))
        ),
        "functions lost without any code": _is_silent(resources()),
        "functions lost in a section of data": _is_silent(plain),
        "functions lost beside other code": _is_silent(beside),
        "functions of the program's own symbols, lost": _is_silent(_with_symbols(plain), {}),
        "the same, lost beside other code": _is_silent(_with_symbols(beside), {}),
        "functions without a size, lost": _is_silent(plain, {}, SIZES),
        "the same, listed with a size of 0": _is_silent(plain, dict.fromkeys(SIZES, 0)),
        "functions lost, though a label lies in code": _is_silent(beside, SIZES, [stub]),
    }
    controls = {
        "SH-4 after bra-shaped data": _sh4_offsets(0xD001, nop, ret, nop, 0xA000, r8, pr, r8, ret, nop) == {12},
        "SH-4 after one word": _sh4_offsets(0x9002, nop, ret, nop, pr, pr, r8, ret, nop) == {10},
        "SH-4 indirect leaf": _sh4_offsets(0xD001, nop, ret, nop, 12, 0x8C01, 0xE001, ret, nop) == {12},
        "SH-4 bsr to leaf": _sh4_offsets(0xB006, nop, 0xD001, ret, nop, 0, 0, 0, 0xE001, ret, nop) == {16},
        "SH-4 PC aligned by VA": _sh4_offsets(0xD001, ret, nop, pr, r8, pr, r8, ret, nop, base=0x8C010002) == {10},
        "Xenon leaves and exact records": dict(function_ranges(image, {})) == expected,
        "SDA pattern would match on GameCube": fixed_registers(replace(image, arch="ppc_32_be"))
        == {2: 0x80001000, 13: 0x80002000},
        "valid PE relocation": len(_reloc_block(struct.pack("<IIHH", 0x1000, 12, 0x3000, 0)).fixups) == 1,
        "empty extended COFF table": _accepted(_extended, struct.pack("<I6x", 1)),
        "flagged code alone": _code(program(CODE_FLAGS)) == [".text"],
        "functions of flagged code": _reads(program(CODE_FLAGS)),
        ".text without a code flag": _code(program()) == [".text"],
        "functions of .text without a code flag": _reads(program()),
        ".text without a code flag or an entry point": _code(program(entry=None)) == [".text"],
        ".TEXT without a code flag or an entry point": _code(program(name=".TEXT", entry=None))
        == [".TEXT"],
        ".Text without a code flag, the entry point elsewhere": _code(
            program(name=".Text", entry=stub, extra=UNFLAGGED)
        ) == [".Text", "stub"],
        "constants and code of a dump are read-only": _read_only(program()) == [".text", ".rdata"],
        "code of a dump by its entry point is read-only": _read_only(program(name="CODE"))
        == ["CODE", ".rdata"],
        "a .RDATA of a dump is read-only": _read_only(
            pe_program([Section(".text", TEXT_VA, UNFLAGGED), Section(".RDATA", RDATA_VA, UNFLAGGED)])
        ) == [".text", ".RDATA"],
        "read-only sections of a program with flags": _read_only(program(CODE_FLAGS))
        == [".text", ".rdata"],
        "functions of the program's own symbols": _reads(_with_symbols(program()), {}),
        "functions without a size": _reads(program(), {}, SIZES),
        "labels inside functions split none": _reads(program(), SIZES, labels),
        "labels outside the code beside functions in it": _reads(program(), SIZES, [DATA_VA]),
        "a section of another name with the entry point": _code(program(name="CODE")) == ["CODE"],
        "resources without known functions": function_ranges(parse_pe(resources()), {}) == [],
    }  # fmt: skip
    return judge_plants(faults, controls)
