"""Programs whose sections say too little of what is code, for `dp.py onboard --plant`: data that
must not pass for code or for constants, and known functions that must not get lost without a
word."""
from __future__ import annotations

import struct
from collections.abc import Collection
from dataclasses import dataclass, replace

from formats.base import BinaryImage, SymbolDef
from formats.pe_coff import parse_pe
from symbols.function_ranges import LostFunctionsError, function_ranges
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


def run_range_plants() -> PlantReport:
    unstored = [Section(".text", TEXT_VA, UNFLAGGED, is_stored=False)]
    unstored_rdata = [*unstored, Section(".rdata", RDATA_VA, UNFLAGGED, is_stored=False)]
    plain, beside = program(name="plain", entry=None), program(extra=CODE_FLAGS)
    stub = DATA_VA + 0x1000
    labels = [va + LABEL for va in SIZES]
    faults = {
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
