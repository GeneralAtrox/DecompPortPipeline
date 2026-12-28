"""Faults that the review of Phase 2 found: each of these passed unnoticed before."""
from __future__ import annotations

import dataclasses
import json
import struct
from bisect import bisect_left
from functools import cache
from pathlib import Path

import pytest

from compilers.clues import CompilerFingerprint
from compilers.fingerprint import fingerprint_functions, fingerprint_image
from compilers.msvc.msvc6 import RTM_SP3
from compilers.plants import _variadic
from core.onboard.onboard import ingest, open_workspace
from formats import load_binary
from matching.fast_verify import verify_object_against_target, verify_slice
from symbols.readers.debug_fixtures import build_msf
from symbols.readers.debug_readers import read_debug_file
from tests.binary_fixtures import COFF_DATA, COFF_TEXT, Sec, Sym, coff_object
from tests.test_formats_and_arch import load, needs
from tests.test_reference_proof_plants import ONE, reader_unit, rejected
from tests.test_symbol_matchers_plants import BW1, bw1_names

plant = pytest.mark.plant
DIR32, REL32 = 6, 20

# --- code behind an inline jump table ----------------------------------------------------------


def switch(entries: int, behind: bytes, reached: int | None, relocs=()) -> bytes:
    """`_f`: `jmp [eax*4+table]`, two `ret`, the table, and `behind`. All entries lead to a `ret`,
    except the last one, which leads to the offset `reached` in `behind`."""
    table = 9
    after = table + 4 * entries
    cases = [7] * (entries - 1) + [7 if reached is None else after + reached]
    code = b"\xff\x24\x85" + struct.pack("<I", table) + b"\xc3\xc3"
    code += struct.pack(f"<{entries}I", *cases) + behind
    fields = [(3, 0, DIR32)] + [(table + 4 * i, 0, DIR32) for i in range(entries)]
    fields += [(after + at, symbol, kind) for at, symbol, kind in relocs]
    symbols = [Sym("_f", 1, 0, True), Sym("_g", 0)]
    return coff_object([Sec(".text", code, COFF_TEXT, tuple(fields))], symbols)


def verifies(work, data: bytes) -> bool:
    found = load(work, data).slice_symbol("_f")
    return verify_slice(found, found).verified


CALL, FAR = b"\xe8" + bytes(4), b"\xe8" + struct.pack("<i", 0x100)


@plant
def test_plant_call_that_looks_like_byte_indexes_of_a_long_table(work):
    """E8h is less than 233, so the call could pass for indexes. A jump behind it leads there."""
    back = b"\xc3\xeb\xf8"  # ret; jmp to the call
    assert verifies(work, switch(233, CALL + back, 6, [(1, 1, REL32)]))
    assert not verifies(work, switch(233, FAR + back, 6)), "nothing says what is called"


@plant
def test_plant_instruction_cut_by_a_guessed_table(work):
    """The first bytes of `push 0C21234h` are below 106, and from its C2h on the call is hidden."""
    push = b"\x68\x34\x12\xc2\x00"
    assert verifies(work, switch(106, push + CALL + b"\xc3", None, [(6, 1, REL32)]))
    assert not verifies(work, switch(106, push + FAR + b"\xc3", None))


@plant
@pytest.mark.parametrize("recorded", [True, False])
def test_plant_byte_table_that_the_code_reads(work, recorded):
    """cmp eax, 3; ja; xor ecx, ecx; mov cl, [eax+bytes]; jmp [ecx*4+table]. Four indexes follow
    the table's 234 addresses, one of them E9h, then a call. Only the call must be recorded."""
    entries = 234
    head = b"\x83\xf8\x03\x77\x0f\x33\xc9\x8a\x88" + bytes(4) + b"\xff\x24\x8d" + bytes(4)
    ret, table = len(head), len(head) + 2
    indexes = table + 4 * entries
    call = indexes + 4
    code = bytearray(head + b"\xc3\xc3" + struct.pack(f"<{entries}I", *[ret] * entries))
    code += b"\0\1\xe9\0" + (CALL if recorded else FAR) + b"\xc3"
    struct.pack_into("<I", code, 9, indexes)
    struct.pack_into("<I", code, 16, table)
    code[4] = ret - 5  # to the `ret`
    fields = [(9, 0, DIR32), (16, 0, DIR32)]
    fields += [(table + 4 * i, 0, DIR32) for i in range(entries)]
    fields += [(call + 1, 1, REL32)] * recorded
    symbols = [Sym("_f", 1, 0, True), Sym("_g", 0)]
    data = coff_object([Sec(".text", bytes(code), COFF_TEXT, tuple(fields))], symbols)
    assert verifies(work, data) == recorded


# --- a variable is not a string literal --------------------------------------------------------


@plant
@pytest.mark.parametrize("target, proven", [("$SG7", True), ("_$S1", False), ("_counter", False)])
def test_plant_literal_against_a_named_variable(work, target, proven):
    """Both hold the same bytes in writable data, where only a literal is known by its bytes."""

    def unit(name: str, file: str):
        local = name != "_counter"
        data = reader_unit([name], {name: ONE}, flags=COFF_DATA, local=local)
        return load(work, data, name=file)

    given, compiled = unit(target, "target.obj"), unit("$SG1", "a.obj")
    report = verify_object_against_target(given, compiled, "_f")
    assert report.verified if proven else rejected(report, "")


# --- types of Visual C++ 4 ---------------------------------------------------------------------


@plant
def test_plant_members_behind_a_nested_type_of_vc4(work):
    """`struct Point { typedef int Number; int y; }`. A nested type has no attributes there."""

    def name(text: str) -> bytes:
        return bytes([len(text)]) + text.encode()

    def record(kind: int, body: bytes) -> bytes:
        body += bytes(-(len(body) + 4) % 4)
        return struct.pack("<HH", len(body) + 2, kind) + body

    def padded(row: bytes) -> bytes:
        return row + bytes([0xF0 + (-len(row) % 4)] * (-len(row) % 4))

    fields = padded(struct.pack("<HH", 0x0409, 0x74) + name("Number"))
    fields += padded(struct.pack("<HHHH", 0x0406, 0x74, 3, 4) + name("y"))
    types = record(0x0204, fields)
    types += record(0x0005, struct.pack("<6H", 1, 0x1000, 0, 0, 0, 8) + name("Point"))
    header = struct.pack("<IHHII", 19951122, 0x1000, 0x1002, len(types), 0)
    path = work / "vc4.pdb"
    path.write_bytes(build_msf([b"", b"", header + types], new=False))
    (point,) = read_debug_file(path).types
    assert [(field.name, field.offset) for field in point.fields] == [("y", 4)]


# --- LHDLL, the unit that Visual C++ 6 before SP4 made -----------------------------------------

EXE = BW1 / "orig/BW1W120/runblack-decrypted.exe"
SPLITS = BW1 / "config/BW1W120/splits.txt"
LHDLL = "Lionhead/LHDLL/ver1.0/LHDLL.cpp"


@cache
def program():
    needs(EXE)
    image = load_binary(EXE, "BW1W120")
    return image, fingerprint_image(EXE.read_bytes(), image)


def unit_ranges(unit: str) -> list[tuple[int, int]]:
    needs(SPLITS)
    block = SPLITS.read_text("utf8").split(f"\n{unit}:\n")[1].split("\n\n")[0]
    rows = [row.split() for row in block.splitlines() if ".text" in row]
    return [tuple(int(word.split(":")[1], 16) for word in row[1:3]) for row in rows]


@plant
def test_plant_linked_unit_without_names_is_capped():
    """Its functions as the linked program has them, with nothing that names what they call."""
    image, whole = program()
    names, sizes = bw1_names("BW1W120")
    starts = sorted(sizes)

    def verdict(unit: str):
        places = [
            va
            for low, high in unit_ranges(unit)
            for va in starts[bisect_left(starts, low) : bisect_left(starts, high)]
        ]
        records = [image.slice_va(va, sizes[va], f"0x{va:08X}") for va in places]
        return len(places), fingerprint_functions(records, whole)

    count, found = verdict(LHDLL)
    # The project still names functions of the unit: 26 in the split, 27 with its constructor.
    assert count >= 26 and (found.compiler_id, found.mode_cap) == (RTM_SP3, "mode_b"), found
    assert verdict("Black/Lobbybox.cpp")[1].compiler_id == "msvc6.5_sp5"


@plant
def test_plant_program_of_sp5_does_not_prove_6_0_for_a_unit():
    """7.0 leaves arguments on the stack as RTM/SP3 does, and no literal's name tells which."""
    program_verdict = CompilerFingerprint("msvc6.5_sp5", "msvc", 0.9, ("planted",))
    named = _variadic(6, merged=True)
    literal, *calls = named.relocs
    unnamed = dataclasses.replace(literal, target_name="_some_data")
    record = dataclasses.replace(named, relocs=(unnamed, *calls))
    assert fingerprint_functions([record], program_verdict, lambda _: True).compiler_id != RTM_SP3
    assert fingerprint_functions([named], program_verdict, lambda _: True).compiler_id == RTM_SP3


@plant
@pytest.mark.parametrize("case", ["splits", "override", "map only", "no map"])
def test_plant_onboard_flags_the_unit_without_a_unit_column(work, case):
    """The map has names and sizes only. A part of it keeps the test short."""
    needs(EXE)
    names, sizes = bw1_names("BW1W120")
    build = {
        "id": "BW1W120", "role": "target", "format": "pe_coff", "arch": "x86_32",
        "binaries": [{"name": "runblack.exe", "path": str(EXE)}],
    }  # fmt: skip
    if case != "no map":
        rows = [
            f"{names[va][0]} = .text:0x{va:08X}; // type:function size:0x{sizes[va]:X}\n"
            for va in sorted(sizes)
            if 0x7A0000 <= va < 0x7C0000
        ]
        (work / "symbols.txt").write_text("".join(rows), "utf8")
        build["symbols_hint"] = "symbols.txt"
    if case == "splits":
        (work / "splits.txt").write_bytes(SPLITS.read_bytes())
    if case == "override":
        build["unit_compiler_overrides"] = {"LHDLL": RTM_SP3}
    project = {
        "schema": "decompile-pipeline-project/1", "name": "bw1", "adapter": "bw1_msvc",
        "primary_build": "BW1W120", "builds": [build],
    }  # fmt: skip
    (work / "project.json").write_text(json.dumps(project))
    content, _ = ingest(open_workspace(work / "project.json"))
    units = content["binaries"][0]["units"]
    flagged = {name for name, unit in units.items() if unit["compiler_id"] == RTM_SP3}
    assert len(units) > 10 and flagged
    assert {gap["unit"] for gap in content["gaps"]} >= flagged
    if case == "splits":
        assert flagged == {LHDLL}
    elif case == "override":
        assert "LHDLL" in flagged
    assert len(flagged) <= 3
