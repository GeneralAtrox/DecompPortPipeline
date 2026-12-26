"""References to memory that a program may or may not write to, judged as `dp.py wave` judges them,
for `dp.py prepare --plant`. A dump from SafeDisc marks every section writable, its constants and
its code too, and a constant there must still be told from a variable."""
from __future__ import annotations

import struct
from pathlib import Path

from core.stamp import short_temp_dir
from core.wave_check import Program
from formats.coff_object import parse_coff_object
from matching.fast_verify import VerifyReport, verify_object_against_target
from symbols.plant_report import PlantReport, judge_plants
from symbols.range_plants import (
    CODE_FLAGS, DATA_FLAGS, DATA_VA, RDATA_FLAGS, RDATA_VA, TEXT_VA, UNFLAGGED, Section, pe_program,
)  # fmt: skip

_FUNCTION, _NAME = "_f", "_value"
_VALUE, _OTHER = bytes(range(0x10, 0x18)), bytes(range(0x20, 0x28))
_AT = 0x40  # where the value lies in each section
_LOAD, _RETURN = b"\x8b\x0d", b"\xc3"  # mov ecx, [address]; ret
_SIZE = len(_LOAD) + 4 + len(_RETURN)


def _object(section: str, flags: int, value: bytes) -> bytes:
    """An x86-32 object with the function, and the value it loads in a section of its own."""
    code, header = _LOAD + bytes(4) + _RETURN, 20 + 2 * 40
    relocs = struct.pack("<IIH", len(_LOAD), 1, 6)  # DIR32 to the second symbol
    ends = [header + len(code), header + len(code) + len(relocs)]
    table = struct.pack(
        "<8sIIIIIIHHI", b".text", 0, 0, len(code), header, ends[0], 0, 1, 0, CODE_FLAGS
    )
    table += struct.pack(
        "<8sIIIIIIHHI", section.encode(), 0, 0, len(value), ends[1], 0, 0, 0, 0, flags
    )
    symbols = struct.pack("<8sIhHBB", _FUNCTION.encode(), 0, 1, 0x20, 2, 0)
    symbols += struct.pack("<8sIhHBB", _NAME.encode(), 0, 2, 0, 2, 0)
    head = struct.pack("<HHIIIHH", 0x14C, 2, 0, ends[1] + len(value), 2, 0, 0)
    return head + table + code + relocs + value + symbols + struct.pack("<I", 4)


CONSTANT = _object(".rdata", RDATA_FLAGS, _VALUE)
OTHER_CONSTANT = _object(".rdata", RDATA_FLAGS, _OTHER)
VARIABLE = _object(".data", DATA_FLAGS, _VALUE)


def _judge(folder: Path, compiled: bytes, section_va: int, is_dump: bool = True) -> VerifyReport:
    """The function against a program whose own one loads the value from that section."""
    address = section_va + _AT
    code = (_LOAD + struct.pack("<I", address) + _RETURN).ljust(_AT, b"\xcc") + _VALUE
    flags = [UNFLAGGED] * 3 if is_dump else [CODE_FLAGS, RDATA_FLAGS, DATA_FLAGS]
    places = zip((".text", ".rdata", ".data"), (TEXT_VA, RDATA_VA, DATA_VA), flags)
    path = folder / "game.exe"
    path.write_bytes(pe_program([
        Section(name, va, its, code if va == TEXT_VA else bytes(_AT) + _VALUE)
        for name, va, its in places
    ]))  # fmt: skip
    program = Program(path, "pe", {_FUNCTION: (TEXT_VA,), _NAME: (address,)}, "planted")
    unit = parse_coff_object(compiled, "f.obj", "planted")
    return verify_object_against_target(program.target(), unit, _FUNCTION, va=TEXT_VA, size=_SIZE)


def run_access_plants() -> PlantReport:
    with short_temp_dir("access-plants") as folder:

        def accepts(*case) -> bool:
            return _judge(folder, *case).verified

        def is_refused_as(storage: str, *case) -> bool:
            """Refused, and for where the value lies rather than for anything else."""
            report = _judge(folder, *case)
            return not report.verified and any(storage in m for m in report.reloc_mismatches)

        read_only, writable = "target is in read-only data", "target is in writable data"
        faults = {
            "a variable for a constant in a dump's .text": not is_refused_as(
                read_only, VARIABLE, TEXT_VA
            ),
            "a variable for a constant in a dump's .rdata": not is_refused_as(
                read_only, VARIABLE, RDATA_VA
            ),
            "a constant for a variable in a dump's .data": not is_refused_as(
                writable, CONSTANT, DATA_VA
            ),
            "another constant than the one in a dump's .rdata": accepts(OTHER_CONSTANT, RDATA_VA),
            "another constant than the one in a dump's .text": accepts(OTHER_CONSTANT, TEXT_VA),
            "a variable for a constant in flagged .rdata": accepts(VARIABLE, RDATA_VA, False),
            "a variable for a constant in flagged .text": accepts(VARIABLE, TEXT_VA, False),
        }
        controls = {
            "a constant in a dump's .rdata": accepts(CONSTANT, RDATA_VA),
            "a constant in a dump's .text": accepts(CONSTANT, TEXT_VA),
            "a variable in a dump's .data": accepts(VARIABLE, DATA_VA),
            "a constant in flagged .rdata": accepts(CONSTANT, RDATA_VA, False),
            "a constant in flagged .text": accepts(CONSTANT, TEXT_VA, False),
            "a variable in flagged .data": accepts(VARIABLE, DATA_VA, False),
        }
    return judge_plants(faults, controls)
