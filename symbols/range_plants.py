"""Programs whose sections say too little of what is code, for `dp.py onboard --plant`: data that
must not pass for code, and known functions that must not get lost without a word."""
from __future__ import annotations

import struct
from dataclasses import dataclass

from formats.pe_coff import parse_pe
from symbols.function_ranges import LostFunctionsError, function_ranges
from symbols.plant_report import PlantReport, judge_plants

BASE, TEXT_VA, RDATA_VA, DATA_VA = 0x400000, 0x401000, 0x402000, 0x403000
CODE_FLAGS, RDATA_FLAGS, DATA_FLAGS = 0x60000020, 0x40000040, 0xC0000040
UNFLAGGED = DATA_FLAGS  # what a dump of a SafeDisc program gives to every section
FUNCTION = b"\x55\x8b\xec\xb8\x01\0\0\0\x5d\xc3"
SIZES = {TEXT_VA + 0x10 * index: len(FUNCTION) for index in range(4)}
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


def _reads(data: bytes) -> bool:
    """Whether the four functions come out, each with its size, and nothing else."""
    try:
        return dict(function_ranges(parse_pe(data), SIZES)) == SIZES
    except LostFunctionsError:
        return False


def _is_silent(data: bytes) -> bool:
    try:
        function_ranges(parse_pe(data), SIZES)
    except LostFunctionsError:
        return False
    return True


def run_range_plants() -> PlantReport:
    unstored = [Section(".text", TEXT_VA, UNFLAGGED, is_stored=False)]
    faults = {
        "resources that pass for code": bool(_code(resources())),
        "an entry point in .data that makes it code": bool(_code(program(name="a", entry=DATA_VA))),
        "an entry point in .rdata that makes it code": bool(
            _code(program(name="a", entry=RDATA_VA))
        ),
        "an entry point outside every section": bool(_code(program(name="a", entry=BASE + 0x9000))),
        "a .text without bytes that passes for code": bool(_code(pe_program(unstored))),
        "a .text of data beside code that is flagged": ".text" in _code(program(extra=CODE_FLAGS)),
        "functions lost without any code": _is_silent(resources()),
        "functions lost in a section of data": _is_silent(program(name="plain", entry=None)),
        "functions lost beside other code": _is_silent(program(extra=CODE_FLAGS)),
    }
    controls = {
        "flagged code alone": _code(program(CODE_FLAGS)) == [".text"],
        "functions of flagged code": _reads(program(CODE_FLAGS)),
        ".text without a code flag": _code(program()) == [".text"],
        "functions of .text without a code flag": _reads(program()),
        ".text without a code flag or an entry point": _code(program(entry=None)) == [".text"],
        "a section of another name with the entry point": _code(program(name="CODE")) == ["CODE"],
        "resources without known functions": function_ranges(parse_pe(resources()), {}) == [],
    }
    return judge_plants(faults, controls)
