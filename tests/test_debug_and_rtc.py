"""Debug, map and embedded-metadata readers: synthetic files, real files and planted faults."""
from __future__ import annotations

import struct
import subprocess
from pathlib import Path

import pytest

from core.cleanroom import CleanRoomViolation
from core.run_scope import compiler_timeout
from symbols.readers import debug_fixtures as fixtures
from symbols.readers.debug_readers import read_debug_file
from symbols.readers.rtc_rtti_asserts import (
    extract_metadata, rtc_frames, run_debug_rtc_plants, source_references,
)  # fmt: skip
from symbols.readers.rtti import extract_rtti
from symbols.readers.stabs_mdebug import Stab, read_stabs
from symbols.readers.debug_model import Collector

PHANGRADE = Path("C:/Projects/Phangrade")
BW1 = Path("D:/bw1-decomp")
MSVC = Path("C:/Program Files/Microsoft Visual Studio/2022/Community/VC/Tools/MSVC")


def real(path: Path) -> Path:
    if not path.is_file():
        pytest.skip(f"{path} is not on this machine")
    return path


def read(work: str, name: str, data: bytes):
    path = Path(work) / name
    path.write_bytes(data)
    return read_debug_file(path, zword_path="", dwarfdump_path="")


def named(result, name: str):
    return next(s for s in result.symbols if s.name == name)


@pytest.mark.parametrize("new", [True, False], ids=["msf7", "pdb2"])
def test_pdb(work, new):
    result = read(work, "a.pdb", fixtures.build_pdb(new))
    assert result.format_name == ("pdb_msf7" if new else "pdb_pdb2")
    assert [(f.name, f.type_name, f.offset) for f in result.types[0].fields] == [
        ("x", "int", 0), ("y", "int", 4)
    ]  # fmt: skip
    add = named(result, "add")
    assert (add.va, add.size, add.kind, add.unit) == (0x10, 32, "func", "a.obj")
    assert [(v.name, v.type_name, v.offset, v.storage) for v in add.locals_info] == [
        ("p", "Point", -8, "stack")
    ]
    assert named(result, "?sub@@YAHXZ").va == 0x40


@pytest.mark.parametrize("version", [2, 4])
def test_dwarf(work, version):
    elf = fixtures.build_elf(fixtures.dwarf_sections(version), (("extra", 0x2000, 8),))
    result = read(work, "a.elf", elf)
    add = named(result, "add")
    assert (add.va, add.size, add.unit) == (0x1000, 0x20, "a.c")
    assert [(v.name, v.type_name, v.offset, v.storage) for v in add.locals_info] == [
        ("n", "int", 8, "param")
    ]
    assert named(result, "extra").size == 8


def test_dwarf5_falls_back_to_the_symbol_table(work):
    sections = fixtures.dwarf_sections(5)
    result = read(work, "a.elf", fixtures.build_elf(sections, (("main", 0x1000, 4),)))
    assert result.format_name == "elf_dwarf5_symtab"
    assert named(result, "main").size == 4
    assert any("DWARF 5" in w for w in result.warnings)


def test_stabs():
    found = Collector()
    read_stabs(
        [
            Stab(0x64, 0, 0, "a.c"),
            Stab(0x80, 0, 0, "int:t(0,1)=r(0,1);0;-1;"),
            Stab(0x80, 0, 0, "Point:T(0,2)=s8x:(0,1),0,32;y:(0,1),32,32;;"),
            Stab(0x24, 7, 0x100, "add:F(0,1)"),
            Stab(0xA0, 0, 8, "n:p(0,1)"),
            Stab(0x80, 0, 0xFFFFFFFC, "t:(0,1)"),
            Stab(0x24, 0, 0x20, ""),
        ],
        found,
    )
    result = found.result("stabs")
    add = named(result, "add")
    assert (add.va, add.size, add.source_file, add.line) == (0x100, 0x20, "a.c", 7)
    assert [(v.name, v.type_name, v.offset, v.storage) for v in add.locals_info] == [
        ("n", "int", 8, "param"), ("t", "int", -4, "stack")
    ]  # fmt: skip
    point = next(t for t in result.types if t.name == "Point")
    assert [(f.name, f.type_name, f.offset) for f in point.fields] == [
        ("x", "int", 0), ("y", "int", 4)
    ]  # fmt: skip


def test_mdebug(work):
    strings = b"\0a.c\0add\0n\0"
    symbols = [(5, 0x100, 6, 1), (9, 8, 3, 5), (5, 0x30, 8, 1)]  # proc, param, end
    base = 52 + 96  # the ELF header, then the symbolic header
    symbol_at, string_at = base, base + 12 * len(symbols)
    file_at = string_at + len(strings)
    header = [0] * 23
    header[7:9] = len(symbols), symbol_at
    header[13:15] = len(strings), string_at
    header[17:19] = 1, file_at
    body = struct.pack("<hh23i", 0x7009, 0, *header)
    body += b"".join(struct.pack("<iII", n, v, st | sc << 6) for n, v, st, sc in symbols)
    body += strings + struct.pack("<6i", 0, 1, 0, len(strings), 0, 3).ljust(72, b"\0")
    result = read(work, "a.elf", fixtures.build_elf({".mdebug": body}))
    add = named(result, "add")
    assert (add.va, add.size, add.unit) == (0x100, 0x30, "a.c")
    assert [(v.name, v.offset, v.storage) for v in add.locals_info] == [("n", 8, "param")]


def _psyq_record(value: int, kind: int, *parts: bytes) -> bytes:
    return struct.pack("<IB", value, kind) + b"".join(parts)


def test_psyq_sym(work):
    def text(value: str) -> bytes:
        return bytes([len(value)]) + value.encode()

    function = struct.pack("<HIHII", 30, 24, 31, 0, 0) + struct.pack("<I", 5)
    data = b"MND\x01\0\0\0\0"
    data += _psyq_record(0x80010000, 0x8C, function, text("a.c"), text("main"))
    data += _psyq_record(16, 0x94, struct.pack("<HHI", 1, 4, 4), text("i"))
    data += _psyq_record(0x80010040, 0x8E, struct.pack("<I", 9))
    main = named(read(work, "a.sym", data), "main")
    assert (main.va, main.size, main.source_file, main.line) == (0x80010000, 0x40, "a.c", 5)
    assert [(v.name, v.type_name, v.offset) for v in main.locals_info] == [("i", "int", 16)]


MSVC_MAP = b""" Preferred load address is 00400000
 0001:00000000 00000040H .text CODE
  Address         Publics by Value              Rva+Base       Lib:Object
 0001:00000000       ?f@@YAXXZ                  00401000 f   a.obj
 0001:00000010       _g                         00401010 f i b:c.obj
"""
MWCC_MAP = b""".text section layout
  Starting        Virtual
  address  Size   address
  -----------------------
  00000000 000040 80003100  1 .text \ta.o
  00000000 000024 80003100  4 f__Fv \ta.o
  UNUSED   000008 ........ g__Fv a.o
"""
SN_MAP = (
    b"Address  Size     Align Out     In      File    Symbol\n"
    b"00010000 00000040    16 .text\n"
    b"00010000 00000040     4         .text._Z1fv\n"
    b"00010000 00000040     4                 c:/x/a.o:(.text._Z1fv)\n"
    b"00010000 00000040     0                         f()\n"
)


@pytest.mark.parametrize(
    "data, kind, name, va, size",
    [
        (MSVC_MAP, "msvc_map", "?f@@YAXXZ", 0x401000, 0x10),
        (MWCC_MAP, "mwcc_map", "f__Fv", 0x80003100, 0x24),
        (SN_MAP, "sn_map", "f()", 0x10000, 0x40),
        (b"0x100\n0x8 a\n0x20 b\n", "smap", "a", 8, 0x18),
        (b"f = .text:0x00401000; // type:function size:0x40\ne = extern;\n",
         "symbols_txt", "f", 0x401000, 0x40),
        (struct.pack("<4I", 1, 16, 0, 1) + b"f".ljust(152, b"\0") + struct.pack("<II", 0x81, 6),
         "vita_binmap", "f", 0x80, 6),
    ],
    ids=["msvc", "mwcc", "sn", "smap", "symbols_txt", "binmap"],
)  # fmt: skip
def test_maps(work, data, kind, name, va, size):
    result = read(work, "a.map", data)
    symbol = named(result, name)
    assert (result.format_name, symbol.va, symbol.size, symbol.kind) == (kind, va, size, "func")


def test_rtc_locals():
    (frame,) = rtc_frames(fixtures.rtc_program())
    assert frame.function_va == fixtures.CODE_VA
    assert [(v.name, v.offset, v.size) for v in frame.locals_info] == [("buf", -24, 16)]
    result = extract_metadata(fixtures.rtc_program())
    assert result.symbols[0].locals_info == frame.locals_info


@pytest.mark.parametrize(
    "program, symbol",
    [
        (fixtures.msvc_rtti_program(), "??_7Foo@@6B@"),
        (fixtures.abi_program(True), "_ZTV7Derived"),
        (fixtures.abi_program(False), "__vt__7Derived"),
    ],
    ids=["msvc", "itanium", "mwcc"],
)
def test_rtti(program, symbol):
    result = extract_rtti(program)
    (table,) = result.vtables
    assert (table.symbol, table.slots) == (symbol, (fixtures.CODE_VA, fixtures.CODE_VA + 4))
    derived = next(c for c in result.classes if c.name == table.class_name)
    assert derived.bases == (() if table.class_name == "Foo" else (("Base", 0),))
    metadata = extract_metadata(program)
    slots = next(t for t in metadata.types if t.name == symbol).fields
    assert [int(f.type_name, 16) for f in slots] == list(table.slots)


def test_assert_strings_name_files_lines_and_functions():
    strings = b"c:\\src\\a.cpp\0" + b"Thing::Run: bad state\0"
    message = fixtures.DATA_VA + strings.index(b"Thing")
    code = b"\x55\x8b\xec\x6a\x2a\x68" + struct.pack("<I", fixtures.DATA_VA)
    code += b"\x68" + struct.pack("<I", message) + b"\xc3"
    program = fixtures.image(code, strings)
    refs = source_references(program)
    assert [(r.source_file, r.line, r.function_name) for r in refs] == [
        ("c:\\src\\a.cpp", 42, ""), ("", 0, "Thing::Run")
    ]  # fmt: skip
    (symbol,) = extract_metadata(program).symbols
    assert (symbol.name, symbol.source_file, symbol.line) == ("Thing::Run", "c:\\src\\a.cpp", 42)


def test_marked_repository_is_refused(work):
    (Path(work) / "CLEANROOM.md").write_text("test truth only", encoding="ascii")
    with pytest.raises(CleanRoomViolation):
        read(work, "symbols.txt", b"f = .text:0x10; // type:function\n")


@pytest.mark.plant
def test_every_planted_fault_is_rejected():
    results = run_debug_rtc_plants()
    assert len(results) > 25
    assert [name for name, rejected in results if not rejected] == []


@pytest.mark.parametrize("target", ["x86", "x64"])
def test_real_rtc_object(work, target):
    """MSVC only compiles the file; the object is read and never linked or run."""
    compilers = sorted(MSVC.glob(f"*/bin/Hostx64/{target}/cl.exe"))
    if not compilers:
        pytest.skip("no MSVC on this machine")
    source = Path(work) / "a.cpp"
    source.write_text(
        'extern "C" void use(void*);\n'
        "int frame() { char buffer[24]; int table[6]; use(buffer); use(table); return table[1]; }\n",
        encoding="ascii",
    )
    command = [str(compilers[-1]), "/nologo", "/c", "/Od", "/RTC1", "/GS-", "/Foa.obj", "a.cpp"]
    done = subprocess.run(command, cwd=work, capture_output=True, timeout=compiler_timeout(90.0), shell=False)
    assert done.returncode == 0, done.stdout
    from formats import load_object

    result = extract_metadata(load_object(Path(work) / "a.obj"))
    (frame,) = [s for s in result.symbols if s.locals_info]
    assert sorted((v.name, v.size) for v in frame.locals_info) == [("buffer", 24), ("table", 24)]


def test_real_mac_traceback():
    result = read_debug_file(real(BW1 / "orig/BW1M119/Black & White"))
    assert sum(s.kind == "func" for s in result.symbols) >= 21_768


def test_real_vtables_match_the_symbol_list():
    program = real(BW1 / "orig/BW1W120/runblack-decrypted.exe")
    truth = read_debug_file(real(BW1 / "config/BW1W120/symbols.txt"))
    expected = {s.va: s.name for s in truth.symbols if s.name.startswith("??_7")}
    from formats import load_binary

    result = extract_metadata(load_binary(program))
    found = {s.va: s.name for s in result.symbols if s.kind == "vtable"}
    shared = expected.keys() & found.keys()
    assert len(shared) >= 1000
    assert all(expected[va] == found[va] for va in shared)
    assert {"GameThing", "WorshipSite", "Creature"} <= {t.name for t in result.types}
    assert len(result.units) > 300


def test_real_ps2_dwarf1():
    folder = PHANGRADE / "Integrations/PS2/PDBs/[PS2] Shinobi (USA) (Demo) (DWARF)"
    result = read_debug_file(real(folder / "SHINOBI.ELF"))
    functions = [s for s in result.symbols if s.kind == "func"]
    assert len(functions) > 11_000
    assert sum(len(s.locals_info) for s in functions) > 12_000


def test_real_msvc_map():
    path = PHANGRADE / "Integrations/Xbox360/TooHuman/port/build_online/xbox_run.map"
    result = read_debug_file(real(path))
    assert result.format_name == "msvc_map"
    assert sum(s.kind == "func" for s in result.symbols) > 100_000
