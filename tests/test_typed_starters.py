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


def test_win_free_function_emits_width_typedefs():
    rows = {0x1000: dict(name="FreeHelper", signature="FreeHelper(uint32_t)", size=5)}
    code = """uint32_t FUN_00001000(uint32_t param_1) {
        return param_1 + 1;
    }"""
    src = draft("x86_32", bytes.fromhex("8b44240440c3"), rows, code)
    assert "typedef unsigned int uint32_t;" in src
    assert compile_text(src, False).slice_symbol("?FreeHelper@@YAII@Z").raw_bytes


def test_win_member_value_enum_and_dual_types():
    rows = {0x1000: dict(name="Pick", signature="Unit::Pick(TRIBE_TYPE, FlagBox*, FlagBox)", size=4)}
    code = """int __thiscall FUN_00001000(int *param_1, int param_2, int param_3, int param_4) {
        if (param_2 == 0) return 1;
        return 0;
    }"""
    src = draft("x86_32", bytes.fromhex("33c0c20c00"), rows, code)
    assert "typedef int TRIBE_TYPE;" in src
    assert "struct FlagBox { int value; };" in src
    assert compile_text(src, False).slice_symbol("?Pick@Unit@@QAEHHPAUFlagBox@@U2@@Z").raw_bytes


@pytest.mark.plant
@pytest.mark.parametrize("offset,width", [(6, 16), (4, 8)])
def test_overlap_refuses_member_draft(offset, width):
    from matching.starter.win32 import member_draft

    body = "{ return *(int *)((int)this + 4) + *(uint%d_t *)((int)this + %d); }" % (width, offset)
    assert member_draft(dict(name="Test", signature="Unit::Test()"), "int", [], body, {}, []) is None


@pytest.mark.plant
def test_component_overlap_refuses_member_draft():
    from matching.starter.win32 import member_draft

    calls = {0x2000: dict(name="Ready", signature="Point::Ready()")}
    instructions = [SimpleNamespace(mnemonic="lea", op_str="ecx, [eax + 2]"),
                    SimpleNamespace(mnemonic="call", op_str="0x2000")]
    row = dict(name="Test", signature="Unit::Test()")
    assert member_draft(row, "int", [], "{ Ready(); return this[0]; }", calls, instructions) is None


@pytest.mark.plant
@pytest.mark.parametrize("clobber", [0x8fa80000, 0x3c080001, 0x24080001, 0x00a64021])
def test_saved_inputs_killed(clobber):
    import struct
    from matching.starter.indexed import _live_inputs

    body = "{ int extraout_t0_lo; return extraout_t0_lo; }"
    move, jal = 0x00044025, 0x0c000000  # or t0, zero, a0
    assert _live_inputs(body, [], struct.pack("<III", move, clobber, jal)) == (body, [])
    kept, params = _live_inputs(body, [], struct.pack("<III", move, jal, clobber))
    assert params == ["uint32_t input1"] and "return input1;" in kept


@pytest.mark.plant
def test_ee_repeated_call_types():
    from matching.starter.indexed import _ee

    def emit(calls):
        return _ee(dict(name="Start"), "void", [], "{ int32_t x; float f; " + calls + " }",
                   {1: dict(name="Lookup")}, b"")

    for calls in ("x = Lookup(x); Lookup(1);", "Lookup(1); x = Lookup(x);"):
        source = emit(calls)
        assert source.count('extern "C" int32_t Lookup(int);') == 1
    assert emit("Lookup(x); Lookup();") is None
    assert emit("Lookup(x); Lookup(f);") is None
    assert emit("x = Lookup(); f = Lookup();") is None


@pytest.mark.plant
def test_indexed_member_stack_controls():
    from core.onboard.indexed_plants import _member_controls

    faults, controls = {}, {}
    _member_controls(faults, controls)
    assert len(faults) == len(controls) == 9
    assert all(faults.values()), faults
    assert all(controls.values()), controls


@pytest.mark.plant
def test_namespace_function_and_unresolved_tail_refused():
    from core.onboard.indexed_inputs import check_member

    row = dict(signature="Unit::Test()", size=1)
    image = SimpleNamespace(arch="x86_32", read_va=lambda va, size: b"\xc3")
    with pytest.raises(ValueError):
        check_member("?Test@Unit@@YAHXZ", row, image, 0)
    image.read_va = lambda va, size: b"\xff\xe0"
    with pytest.raises(ValueError):
        check_member("?Test@Unit@@QAEHXZ", dict(row, size=2), image, 0)
