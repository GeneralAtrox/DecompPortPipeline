"""Planted faults for every debug reader and metadata scanner: each must be refused."""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Callable

from core.cleanroom import CleanRoomViolation
from core.stamp import short_temp_dir
from symbols.readers import debug_fixtures as fixtures
from symbols.readers.debug_model import DebugFormatError
from symbols.readers.debug_readers import read_debug_file
from symbols.readers.rtc_rtti_asserts import rtc_frames
from symbols.readers.rtti import extract_rtti


def _patched(data: bytes, offset: int, value: bytes) -> bytes:
    return data[:offset] + value + data[offset + len(value) :]


def _file_faults() -> dict[str, bytes]:
    msf7, pdb2 = fixtures.build_pdb(True), fixtures.build_pdb(False)
    elf = fixtures.build_elf(fixtures.dwarf_sections(2))
    info_at = elf.index(fixtures.dwarf_sections(2)[".debug_info"])
    psyq = b"MND\x01\0\0\0\0" + struct.pack("<IBB", 0x80010000, 2, 4) + b"main"
    binmap = struct.pack("<4I", 1, 16, 0, 1) + b"f".ljust(152, b"\0") + struct.pack("<II", 2, 4)
    mdebug = struct.pack("<hh23i", 0x1234, 0, *([0] * 23))
    return {
        "msf7_truncated": msf7[:-1500],
        "msf7_page_size": _patched(msf7, 32, struct.pack("<I", 777)),
        "msf7_directory_page": _patched(msf7, 52, struct.pack("<I", 0x7FFFFF)),
        "msf7_magic": _patched(msf7, 26, b"X"),
        "pdb2_truncated": pdb2[:3000],
        "pdb2_page_count": _patched(pdb2, 50, struct.pack("<H", 0xFFFF)),
        "pdb2_root_page": _patched(pdb2, 60, struct.pack("<H", 0xFFF0)),
        "dwarf_truncated": elf[:-60],
        "dwarf_unit_length": _patched(elf, info_at, struct.pack("<I", 0x7FFFFFF0)),
        "dwarf_unit_version": fixtures.build_elf(fixtures.dwarf_sections(1)),
        "dwarf_stripped": fixtures.build_elf({".text": b"\xc3"}),
        "mdebug_magic": fixtures.build_elf({".mdebug": mdebug}),
        "stabs_partial_entry": fixtures.build_elf({".stab": bytes(13), ".stabstr": b"\0"}),
        "psyq_truncated": psyq[:-2],
        "psyq_record": psyq + struct.pack("<IB", 0, 0x55),
        "binmap_count": _patched(binmap, 0, struct.pack("<I", 7)),
        "symbols_txt_line": b"a = .text:0x10; // type:function\nb = .text:zzz;\n",
        "smap_line": b"0x100\n0x10 first\ngarbage\n",
        "msvc_map_no_symbols": b" Preferred load address is 00400000\n Publics by Value\n",
        "halo_cache_file": b"daeh" + bytes(2044),
        "binary_noise": bytes(range(256)) * 4,
        "empty": b"",
    }


def _rejects_file(folder: Path, name: str, data: bytes) -> bool:
    path = folder / name
    path.write_bytes(data)
    try:
        read_debug_file(path, zword_path="", dwarfdump_path="")
    except DebugFormatError:
        return True
    return False


def _rejects_clean_room(folder: Path) -> bool:
    repo = folder / "marked"
    repo.mkdir()
    (repo / "CLEANROOM.md").write_text("test truth only", encoding="utf-8")
    (repo / "symbols.txt").write_text("a = .text:0x10; // type:function\n", encoding="utf-8")
    try:
        read_debug_file(repo / "symbols.txt")
    except CleanRoomViolation:
        return True
    return False


def _scanner_faults() -> dict[str, Callable[[], bool]]:
    def no_frames(**changes) -> bool:
        return not rtc_frames(fixtures.rtc_program(**changes))

    def forged(pointer: int) -> bool:
        result = extract_rtti(fixtures.msvc_rtti_program(pointer))
        return not result.vtables

    return {
        "rtc_count_too_large": lambda: no_frames(count=100_000),
        "rtc_count_past_section": lambda: no_frames(count=200),
        "rtc_name_outside": lambda: no_frames(name_at=0x12345678),
        "rtc_name_not_text": lambda: no_frames(name_at=fixtures.DATA_VA),
        "rtc_size_negative": lambda: no_frames(size=-4),
        "rtti_pointer_outside": lambda: forged(0x99999999),
        "rtti_pointer_elsewhere": lambda: forged(fixtures.CODE_VA),
    }


def run_controls() -> list[tuple[str, bool]]:
    """Sound inputs beside the faults, and whether each was read. A refusal is a bug too."""
    files = {
        "msf7": fixtures.build_pdb(True),
        "pdb2": fixtures.build_pdb(False),
        "dwarf": fixtures.build_elf(fixtures.dwarf_sections(2)),
        "symbols_txt": b"a = .text:0x10; // type:function\n",
    }
    results = []
    with short_temp_dir("debug-rtc-controls") as temp:
        for name, data in files.items():
            results.append((name, not _rejects_file(Path(temp), name, data)))
    results.append(("rtc_frame", bool(rtc_frames(fixtures.rtc_program()))))
    results.append(("rtti_vtable", bool(extract_rtti(fixtures.msvc_rtti_program()).vtables)))
    return results


def run_plants() -> list[tuple[str, bool]]:
    """(plant, rejected) for all of them."""
    results = []
    with short_temp_dir("debug-rtc-plants") as temp:
        folder = Path(temp)
        for name, data in _file_faults().items():
            results.append((name, _rejects_file(folder, name, data)))
        results.append(("clean_room_path", _rejects_clean_room(folder)))
    for name, check in _scanner_faults().items():
        results.append((name, check()))
    return results
