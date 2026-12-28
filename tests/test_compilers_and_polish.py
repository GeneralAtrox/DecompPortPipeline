"""Compiler fingerprints and the registry, and the faults that the Phase 1 re-check asked about."""
from __future__ import annotations

import dataclasses
import json
import struct
from pathlib import Path

import pytest

from compilers.fingerprint import fingerprint_file, fingerprint_functions, fingerprint_object
from compilers.msvc.msvc6 import RTM_SP3, functions_of
from compilers.registry import CompilerRegistry, RemoteMachine, load_registry
from core.codec import SchemaError
from core.cleanroom import CleanRoomViolation
from formats import load_binary, load_object
from matching.bench_5ver import judge
from matching.fast_verify import LinkedTarget, verify_object_against_target, verify_slice
from matching.identical_twins import twin_digest
from tests.binary_fixtures import (
    COFF_COMDAT,
    COFF_DATA,
    COFF_RDATA,
    COFF_TEXT,
    Sec,
    Sym,
    coff_object,
    pe_file,
)
from tests.test_formats_and_arch import load, needs
from tests.test_reference_proof_plants import DATA_VA, ONE, reader_unit, rejected, verify_reader

plant = pytest.mark.plant
DIR32, REL32 = 6, 20
VA, G, H = 0x401000, 0x401100, 0x401200

BW1 = Path("D:/bw1-decomp")
PORTS = Path("C:/Projects/Phangrade/Integrations")
SKIES = PORTS / "GameCube/SkiesOfArcadia"

# --- code behind an inline jump table ----------------------------------------------------------

SWITCH = b"\xff\x24\x85" + bytes(4) + b"\xc3\xc3" + b"\x8b\xff\x90"  # jmp [eax*4+table]; 2 cases
TABLE, CASES, CALL = len(SWITCH), (7, 8), len(SWITCH) + 8


def switch_unit(callee: str, recorded: bool = True, byte_table: bool = False) -> bytes:
    """`_f`: a switch, its table of two addresses, perhaps a table of byte indexes, and a call."""
    indexes = b"\0\1\1\0" if byte_table else b""
    at = CALL + len(indexes)
    distance = 0 if recorded else 0x100
    code = SWITCH + struct.pack("<II", *CASES) + indexes + b"\xe8" + struct.pack("<i", distance)
    code = code[:3] + struct.pack("<I", TABLE) + code[7:] + b"\xc3"
    relocs = [(3, 0, DIR32), (TABLE, 0, DIR32), (TABLE + 4, 0, DIR32)]
    relocs += [(at + 1, 1, REL32)] if recorded else []
    symbols = [Sym("_f", 1, 0, True), Sym(callee, 0)]
    return coff_object([Sec(".text", code, COFF_TEXT, tuple(relocs))], symbols)


def linked_switch(work, callee_va: int) -> LinkedTarget:
    code = SWITCH[:3] + struct.pack("<I", VA + TABLE) + SWITCH[7:]
    code += struct.pack("<II", *(VA + case for case in CASES))
    code += b"\xe8" + struct.pack("<i", callee_va - (VA + CALL + 5)) + b"\xc3"
    sections = [Sec(".text", code.ljust(0x300, b"\xcc"), COFF_TEXT, va=VA)]
    image = load(work, pe_file(sections), load_binary, "linked.bin")
    return LinkedTarget(image, {"_f": VA, "_g": G, "_h": H})


@plant
@pytest.mark.parametrize("byte_table", [False, True])
def test_plant_unrecorded_call_behind_an_inline_table(work, byte_table):
    good = load(work, switch_unit("_g", byte_table=byte_table)).slice_symbol("_f")
    hidden = load(work, switch_unit("_g", False, byte_table)).slice_symbol("_f")
    assert verify_slice(good, good).verified
    assert not verify_slice(hidden, hidden).verified, "nothing says which function is called"


@plant
def test_plant_other_callee_behind_an_inline_table_of_a_program(work):
    size = CALL + 6
    compiled = load(work, switch_unit("_g"))
    right = verify_object_against_target(linked_switch(work, G), compiled, "_f", size=size)
    wrong = verify_object_against_target(linked_switch(work, H), compiled, "_f", size=size)
    assert right.verified, right.reloc_mismatches
    assert not wrong.verified


# --- `nop`s that a jump table leads to ---------------------------------------------------------


def nop_unit(last_case: int, nops: int, comdat: bool) -> bytes:
    """`_f` jumps through a table in another section, and ends with `nop`s."""
    code = b"\xff\x24\x85" + bytes(4) + b"\xc3" + b"\x90" * nops
    table = struct.pack("<II", 7, last_case)
    text = Sec(".text", code, COFF_TEXT | COFF_COMDAT * comdat, ((3, 1, DIR32),))
    data = Sec(".rdata", table, COFF_RDATA, ((0, 0, DIR32), (4, 0, DIR32)))
    return coff_object([text, data], [Sym("_f", 1, 0, True), Sym("$L1", 2, local=True)])


@plant
@pytest.mark.parametrize("comdat", [False, True])
def test_plant_nops_that_a_nested_table_leads_to_are_code(work, comdat):
    def report(last_case: int):
        target = load(work, nop_unit(last_case, 2, comdat)).slice_symbol("_f")
        return verify_slice(target, load(work, nop_unit(last_case, 0, comdat)).slice_symbol("_f"))

    assert report(last_case=7).verified, "plain alignment may be missing"
    assert not report(last_case=8).verified, "the case at the first nop does not exist here"


# --- variables that MSVC names itself ----------------------------------------------------------


@plant
@pytest.mark.parametrize("name, proven", [("$SG123", True), ("_$S1", False), ("_$S5", False)])
def test_plant_equal_content_proves_only_string_literals(work, name, proven):
    compiled = reader_unit([name], {name: ONE}, flags=COFF_DATA, local=True)
    report = verify_reader(work, compiled, DATA_VA + 4)
    assert report.verified if proven else rejected(report, "unproven")


@plant
def test_plant_static_variables_do_not_make_two_builds_twins(work):
    def digest(name: str, build: str) -> str:
        unit = load(work, reader_unit([name], {name: ONE}, flags=COFF_DATA, local=True))
        return twin_digest(dataclasses.replace(unit.slice_symbol("_f"), build_id=build))

    assert digest("$SG1", "A") == digest("$SG7", "B")
    assert digest("_$S1", "A") != digest("_$S1", "B")


def test_overhead_is_judged_by_processor_time():
    calm, busy = [10.0] * 9, [95.0] * 9
    assert judge([1.0] * 9, [20.0] * 45, calm)["passed"] is True
    assert judge([1.0] * 9, [60.0] * 45, calm)["passed"] is False
    assert judge([2.0] * 9, [20.0] * 45, calm)["passed"] is False
    result = judge([2.0] * 9, [20.0] * 45, busy)
    assert result["passed"] is None and result["overhead_cpu_ms"]["p95"] == 20.0


# --- fingerprints of real files ----------------------------------------------------------------

EXE = "orig/{0}/runblack-decrypted.exe"
REAL = [
    (BW1 / EXE.format("BW1W100"), "msvc6.4_sp4", None),
    (BW1 / EXE.format("BW1W120"), "msvc6.5_sp5", None),
    (BW1 / "orig/BW1W100/LHLogR.dll", "msvc6.4_sp4", None),
    (BW1 / "orig/BW1W120/LHLogR.dll", "msvc7.0", None),
    (BW1 / "orig/BW1M119/Black & White", "mwcc_mac_ppc", None),
    (SKIES / "decomp/disc/main.dol", "mwcc_2.4.x", None),
]  # fmt: skip


@pytest.mark.parametrize("path, compiler, cap", REAL, ids=lambda value: getattr(value, "name", ""))
def test_real_programs(path, compiler, cap):
    needs(path)
    found = fingerprint_file(path)
    assert (found.compiler_id, found.mode_cap) == (compiler, cap)
    assert found.confidence >= 0.85, found.evidence


def test_real_unit_of_the_missing_compiler_is_capped():
    """LHDLL is the one unit of the game that MSVC 6.0 before SP4 made."""
    path = BW1 / EXE.format("BW1W120")
    needs(path)
    program = fingerprint_file(path)
    units = {}
    for name in ("LHDLL", "LH3DP3"):
        files = sorted((BW1 / "build/BW1W120/obj").rglob(f"{name}.o*"))
        if not files:
            pytest.skip(f"no split object {name}")
        units[name] = load_object(files[0])
    found = {name: fingerprint_object(unit, program) for name, unit in units.items()}
    assert found["LHDLL"].compiler_id == RTM_SP3
    assert found["LHDLL"].mode_cap == "mode_b" and found["LHDLL"].compiler_gap_reason
    assert found["LH3DP3"].compiler_id == "icc5.0.1"
    assert fingerprint_functions(functions_of(units["LHDLL"]), program).compiler_id == RTM_SP3


def test_real_mwcc_objects_name_their_compiler():
    folder = SKIES / "Legacy/BuildWork"
    needs(folder)
    built = SKIES / "Legacy/BuildWork/pipeline-gated-check-20261020/step0/build/new"
    files = sorted(built.rglob("match.o"))
    if not files:
        pytest.skip("no compiled units")
    assert {fingerprint_file(path).compiler_id for path in files[:20]} == {"mwcc_2.4.2"}


# --- the registry -------------------------------------------------------------------------------


def test_registry_finds_local_wrapped_and_remote_compilers(work):
    folder = work / "vc65"
    folder.mkdir()
    for name in CompilerRegistry().resolve("msvc6.5_sp5").spec.binaries:
        (folder / name).write_bytes(b"MZ")
    settings = {"compilers": {"msvc6.5_sp5": str(folder)}, "another tool": 1}
    machines = {"machines": [{"host": "laptop2", "compilers": {"msvc7.1": "D:/vc71"}}]}
    (work / "config.json").write_text(json.dumps(settings))
    (work / "machines.json").write_text(json.dumps(machines))
    registry = load_registry(config=work / "config.json", machines=work / "machines.json")
    assert registry.resolve("msvc7.1").remote.host == "laptop2"
    assert registry.is_available("msvc6.x") and not registry.is_available("mwcc_2.4.x")
    wrapper = work / "wibo"
    absent = dataclasses.replace(registry, wrapper=wrapper)
    assert not absent.is_available("msvc6.5_sp5")
    assert "does not exist" in absent.resolve("msvc6.5_sp5").reason
    wrapper.write_bytes(b"")
    wrapped = dataclasses.replace(registry, wrapper=wrapper).resolve("msvc6.5_sp5")
    assert wrapped.kind == "wrapped" and wrapped.toolchain.binaries[0].name == "wibo"


def test_registry_reports_the_missing_compiler():
    found = CompilerRegistry().resolve(RTM_SP3)
    assert not found.is_available and found.kind == "decomp.me" and found.reason


@plant
def test_plant_registry_refuses_unsafe_settings(work):
    with pytest.raises(SchemaError):
        CompilerRegistry(wrapper=Path("C:/Games/runblack.exe"))
    with pytest.raises(SchemaError):
        CompilerRegistry({"msvc5.9": work})
    with pytest.raises(SchemaError):
        RemoteMachine("elsewhere")
    with pytest.raises(CleanRoomViolation):
        RemoteMachine("laptop2", compilers={"mwcc_2.4.7": "D:/src/melee/build/compilers"})
