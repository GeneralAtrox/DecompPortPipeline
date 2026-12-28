"""Exercise both indexed dialects without any game or historical sources."""
from types import SimpleNamespace

import pytest

from compilers.registry import load_registry
from core.onboard.indexed_inputs import starter_symbols
from core.wave.project import compile_flags
from matching.ps2.source import lint_problems
from matching.starter.starter import synthesize_starter
from matching.starter.indexed import IndexedNames
from matching.variant_compile import CompilerBackend


def draft(arch, raw, rows, text):
    image = SimpleNamespace(arch=arch, read_va=lambda va, size: raw)
    symbols = IndexedNames({}, rows, image)
    return synthesize_starter(rows[0x1000]["name"], 0x1000, arch=arch, symbols=symbols, ghidra_code=text).source_code


def compile_text(src, ee):
    assert not lint_problems(src, "work.cpp", {})
    compiler = "mwps2_3.0b52_030722" if ee else "msvc7.1"
    r = load_registry().resolve(compiler)
    if not r.toolchain:
        pytest.skip("missing " + compiler)
    flags = ("-O3,p",) if ee else ("/O2", "/Gy")
    return CompilerBackend(r.toolchain, compile_flags(flags, r.spec.family)).compile_one(src)


@pytest.mark.parametrize("callee", ["EeBody_0_00002000", "fn_00002000"])
def test_ee_view_names_and_typed_receiver(callee):
    rows = {0x1000: dict(name="Begin", unit="main", part_number=0, size=8),
            0x2000: dict(name="Lookup", unit="main", part_number=0, size=8)}
    code = """undefined8 EeBody_0_00001000(undefined8 param_1, undefined4 param_2) {
        undefined8 *puVar1;
        undefined8 uVar2;
        puVar1 = (undefined8 *)param_1;
        uVar2 = EeBody_0_00002000(&param_2,1);
        *puVar1 = uVar2;
        return param_1;
    }"""
    src = draft("mips_32_le", bytes.fromhex("0008000c00000000"), rows, code.replace("EeBody_0_00002000", callee))
    assert 'extern "C" uint64_t Lookup(uint32_t*, int);' in src
    assert 'extern "C" uint64_t* Begin(uint64_t*' in src
    assert all(word not in src for word in ("param_1", "EeBody", "uVar", "fn_", "field_0x"))
    assert compile_text(src, True).slice_symbol("Begin").raw_bytes


def test_ee_visibility_is_part_local_plus_main():
    def program(unit, primary, va):
        rows = {va: dict(name=unit, unit=unit)}
        binary = SimpleNamespace(part=unit, primary=primary, indexed=rows, image=None, build="pal")
        return SimpleNamespace(binary=binary, names={va: unit})

    main, east, west = program("main", True, 1), program("east", False, 2), program("west", False, 2)
    for part in (east, west):
        assert starter_symbols(part, [main, east, west]) == main.names | part.names
    assert starter_symbols(main, [main, east, west]) == main.names


@pytest.mark.parametrize("symbol", ["?Ready@Point@@QBEHXZ", "WinBody_00002000"])
def test_win_member_and_checked_call(symbol):
    rows = {0x1000: dict(name="Test", signature="Unit::Test(State*)", size=11),
            0x2000: dict(name=symbol, signature="Point::Ready() const", size=3)}
    code = """int __thiscall FUN_00001000(int *param_1,undefined4 param_2) {
        int iVar1;
        iVar1 = FUN_00002000();
        return iVar1;
    }"""
    src = draft("x86_32", bytes.fromhex("8d4910e8f80f0000c20400"), rows, code)
    assert "struct State;" in src and "Unit::Test(State* state)" in src
    assert "int Ready() const;" in src and "component)->Ready()" in src
    assert all(word not in src for word in ("param_", "__thiscall", "WinBody_", "FUN_", "iVar1"))
    obj = compile_text(src, False)
    assert obj.slice_symbol("?Test@Unit@@QAEHPAUState@@@Z").raw_bytes
    assert "?Ready@Point@@QBEHXZ" in {s.name for s in obj.symbols}


def test_win_widths_and_virtual_return():
    rows = {0x1000: dict(name="Ratio", signature="Unit::Ratio()", size=6)}
    code = """float10 __fastcall FUN_00001000(int *param_1) {
        if (*(byte *)((int)param_1 + 8))
            return (float10)(**(code **)(*param_1 + 0x20))();
        return 0.0;
    }"""
    src = draft("x86_32", bytes.fromhex("8b01ff5020c3"), rows, code)
    assert "float Unit::Ratio()" in src and "float (__fastcall *invoke" in src
    assert "float10" not in src and "code **" not in src and "uint8_t member" in src
    assert compile_text(src, False).slice_symbol("?Ratio@Unit@@QAEMXZ").raw_bytes
