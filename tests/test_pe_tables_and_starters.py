"""Unit tests for clean-room PE tables and VC 7.1 starter enrichment."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from compilers.registry import load_registry
from core.onboard.pe_tables import PeTables, load_cleanroom_pe
from core.wave.project import compile_flags
from matching.starter.indexed import IndexedNames
from matching.starter.starter import synthesize_starter
from matching.variant_compile import CompilerBackend


def _compile_vc71(src: str):
    r = load_registry().resolve("msvc7.1")
    if not r.toolchain:
        pytest.skip("msvc7.1 not installed")
    flags = compile_flags(("/nologo", "/MT", "/O2", "/G7", "/Gy"), r.spec.family)
    return CompilerBackend(r.toolchain, flags).compile_one(src)


def test_cleanroom_pe_tables_filters_withdrawn_abi_rows_and_loads_metadata(tmp_path):
    (tmp_path / "sigs.tsv").write_text(
        "address\tsize\tmac_symbol\tdemangled\tgrade\tevidence\tnotes\tkind\n"
        "0x401000\t16\t__ZN3Foo3BarEv\tFoo::Bar()\tproven\tvtable\t\tgame\n"
        "0x401020\t20\t__ZN3Foo3BadEv\tFoo::Bad()\tlikely\tbad\t\tgame\n",
        encoding="utf-8",
    )
    (tmp_path / "abi.tsv").write_text(
        "record_group\tfn_va\tsize\tprior_field\tnew_field\tdisposition\tgrade\tevidence\tnotes\n"
        "discrepancy\t0x00401020\t20\tFoo::Bad()\twithdrawn\twithdraw_wrong_mac_match\tstrong\tx\ty\n",
        encoding="utf-8",
    )
    (tmp_path / "rtti.tsv").write_text(
        "rtti_name\tcpp_name\tkind_struct_or_class\ttemplate_family\tr0_va\tr3_va\thierarchy_flags\t"
        "num_base_classes\tdirect_bases_offsets\tprimary_vftable_va\tsecondary_vftable_vas\t"
        "mac_zti_va\tmac_ztv_va\tsizeof_exact\tsizeof_min\tsizeof_max\tsizeof_grade\tsizeof_evidence\t"
        "serialized_flag\tinfo_order\tnotes\n"
        ".?AVStream@@\tStream\tclass\t\t0x1\t0x2\t0x0\t1\t\t0x3\t\t\t\t48\t48\t48\tstrong\tx\tno\t\t\n",
        encoding="utf-8",
    )
    (tmp_path / "vslots.tsv").write_text(
        "vftable_va\tr4_va\towner_rtti\tsubobject_offset\tbase_subobject_rtti\tslot_index\tslot_va\t"
        "target_fn_va\ttarget_fn_kind\tthis_adjust_delta\tis_purecall\ticf_shared_flag\tmac_ztv_va\t"
        "mac_slot_index\tmac_target_symbol\tmac_demangled\tmac_is_weak\talign_grade\talign_evidence\n"
        "0x3\t0x4\t.?AVFoo@@\t0x0\t.?AVFoo@@\t4\t0x13\t0x5000\tfunction\t\tno\tno\t\t\t\tFoo::Read(int)\tno\tproven\tx\n",
        encoding="utf-8",
    )
    (tmp_path / "globals.tsv").write_text(
        "global_va\tend_va\tsize\tsection\tscope_kind\towner_class_or_ns\tproposed_name\tmac_symbol\tcpp_type_hint\n"
        "0x00c12000\t0x00c12004\t4\t.data\tglobal\t\tg_tick_count\t\tuint32_t\n",
        encoding="utf-8",
    )
    rows, ctx = load_cleanroom_pe(
        {
            "signatures": tmp_path / "sigs.tsv",
            "abi_reconciliation": tmp_path / "abi.tsv",
            "rtti_classes": tmp_path / "rtti.tsv",
            "vtable_slots": tmp_path / "vslots.tsv",
            "globals": tmp_path / "globals.tsv",
        },
        SimpleNamespace(sections=[], image_base=0x400000),
    )
    assert 0x401000 in rows and 0x401020 not in rows
    assert ctx.rtti_sizes["Stream"] == 48
    assert ctx.vtable_slots[("Foo", 16)] == "Foo::Read(int)"
    assert ctx.globals_by_va[0xC12000][0] == "g_tick_count"


def test_section_map_loads_dll_functions_and_compiles_vc71(tmp_path):
    (tmp_path / "smap.tsv").write_text(
        "section\tstart_rva\tend_rva\tsize\tkind\towner_band\tsymbol_or_role\tgrade\tevidence\tnotes\n"
        ".text\t0x00004160\t0x00004170\t16\tfunction body\tScript Library API\tProcess\tstrong\texport\t\n"
        ".text\t0x00004170\t0x00004174\t4\talignment fill\tScript Library API\tCC\tstrong\tpad\t\n",
        encoding="utf-8",
    )
    rows, ctx = load_cleanroom_pe(
        {"section_map": tmp_path / "smap.tsv"},
        SimpleNamespace(sections=[], image_base=0x10000000),
    )
    assert list(rows) == [0x10004160]
    ghidra = """int FUN_10004160(int param_1) {
        int iVar1;
        iVar1 = func_0x10005000(param_1, _DAT_10091000);
        return iVar1;
    }"""
    image = SimpleNamespace(arch="x86_32", read_va=lambda va, sz: b"\x33\xc0\xc3" + b"\x90" * (sz - 3))
    symbols = IndexedNames({}, rows, image, ctx)
    src = synthesize_starter(rows[0x10004160]["name"], 0x10004160, arch="x86_32", symbols=symbols, ghidra_code=ghidra).source_code
    assert "func_0x" not in src and "_DAT_" not in src
    assert _compile_vc71(src).slice_symbol("?WinBody_10004160@@YAHH@Z").raw_bytes


def test_vc71_enrichment_handles_multiarg_vcall_globals_rtti_and_unresolved_calls():
    tables = PeTables(
        rtti_sizes={"LHSerialiserFile": 64},
        vtable_slots={("Unit", 0x10): "Unit::ApplyValue(int)"},
        globals_by_va={0x00C12000: ("g_world_scale", "float", 4)},
        fn_sigs_by_va={0x00500000: ("__cdecl", "yes", 0, "int_or_ptr_eax", "")},
    )
    rows = {0x401000: dict(name="Run", signature="Unit::Run(LHSerialiserFile*)", size=8)}
    ghidra = """int __thiscall FUN_00401000(int *param_1, LHSerialiserFile *param_2) {
        int iVar1;
        iVar1 = (**(code **)(*param_1 + 0x10))((int)param_2);
        return func_0x00500000(iVar1, (int)_DAT_00c12000);
    }"""
    image = SimpleNamespace(arch="x86_32", read_va=lambda va, sz: b"\x33\xc0\xc2\x04\x00\x90\x90\x90")
    symbols = IndexedNames({}, rows, image, tables)
    src = synthesize_starter("Run", 0x401000, arch="x86_32", symbols=symbols, ghidra_code=ghidra).source_code
    assert "struct LHSerialiserFile { unsigned char data[64]; };" in src
    assert "ApplyValue" in src and "g_world_scale" in src
    assert "code **" not in src and "func_0x" not in src and "_DAT_" not in src
    assert _compile_vc71(src).slice_symbol("?Run@Unit@@QAEHPAULHSerialiserFile@@@Z").raw_bytes


def test_zword027_lowering_compiles_with_nested_intrinsics_opaque_and_sret_vc71():
    tables = PeTables(rtti_sizes={"TargetBox": 32})
    rows = {
        0x402000: dict(name="WinBody_00402000", signature="Actor::Step(TargetBox&, float&)", size=8),
        0x402100: dict(name="WinBody_00402100", signature="TargetBox::TargetBox()", size=5),
    }
    zword = """uint32_t sub_402000(uint32_t *a1, uint32_t *a2, uint32_t *a3, uint32_t sret_ptr) {
        if (*a1 == 0) __opaque("unmodeled x87 fld");
        uint128_t x = __x86_float_bits32_add__xmm0(mxcsr=mxcsr, a=__flags_x86_logic_and8(a=fs_base, b=1), b=(uint32_t)*a2);
        *a3 = (uint32_t)x + sret_ptr;
        if (x == 0) return;
        sub_402100(a2);
        return unknown_esi_402010;
    }"""
    image = SimpleNamespace(arch="x86_32", read_va=lambda va, sz: b"\xe8\xfb\x00\x00\x00\x33\xc0\xc3")
    symbols = IndexedNames({}, rows, image, tables)
    src = synthesize_starter("WinBody_00402000", 0x402000, arch="x86_32", symbols=symbols, zword_code=zword).source_code
    assert "((void)0);" in src
    assert "__flags_x86_logic_and8" in src
    assert "unsigned int unknown_esi_402010 = 0;" in src
    assert "TargetBox(" not in src  # constructor call must not emit `int TargetBox(...)`
    assert _compile_vc71(src).slice_symbol("?WinBody_00402000@Actor@@QAEIAAUTargetBox@@AAM@Z").raw_bytes


def test_abi_reconciliation_excludes_all_discrepancy_rows(tmp_path):
    (tmp_path / "sigs.tsv").write_text(
        "address\tsize\tmac_symbol\tdemangled\tgrade\tevidence\tnotes\tkind\n"
        "0x401000\t16\tA\tA::Ok()\tproven\tx\t\tgame\n"
        "0x401010\t16\tB\tB::Reg()\tproven\tx\t\tgame\n"
        "0x401020\t16\tC\tC::Width()\tproven\tx\t\tgame\n",
        encoding="utf-8",
    )
    (tmp_path / "abi.tsv").write_text(
        "record_group\tfn_va\tsize\tprior_field\tnew_field\tdisposition\tgrade\tevidence\tnotes\n"
        "discrepancy\t0x00401010\t16\tp\tn\tregister_or_custom_abi\tstrong\tx\ty\n"
        "discrepancy\t0x00401020\t16\tp\tn\tplatform_type_width_delta\tstrong\tx\ty\n"
        "summary\t0x00401000\t16\tp\tn\tok\tstrong\tx\ty\n",
        encoding="utf-8",
    )
    rows, ctx = load_cleanroom_pe(
        {"signatures": tmp_path / "sigs.tsv", "abi_reconciliation": tmp_path / "abi.tsv"},
        SimpleNamespace(sections=[], image_base=0x400000),
    )
    assert ctx.withdrawn_vas == frozenset({0x401010, 0x401020})
    assert list(rows) == [0x401000]
