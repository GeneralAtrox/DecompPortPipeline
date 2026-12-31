"""Deterministic populations and paired, static semantic benchmark controls."""
import json
from types import SimpleNamespace

import pytest

from matching.semantic import benchmark_pe, emit_semantic_c, lift_sh4, semantic_plants as plants
from matching.semantic.benchmark import (
    STRATA, benchmark, body_ranges, emit_one, lift_rows, provenance, sh_summary, stratified_sample,
)
from matching.semantic.benchmark_pe import distribution
from matching.semantic.semantic_plants import words
from modes.mode_c.plants_mode_c import find_visual_cpp
from modes.mode_c.semantic_gate import msvc_strict_compiler
from symbols.cold.hir_unify import unify_subgraph


def test_balanced_even_ranks_and_ties():
    population = [(i + 100 * j, size) for j, size in enumerate((64, 256, 1024, 1025))
                  for i in range(50)]
    sample = stratified_sample(population)
    assert sample == stratified_sample(reversed(population))
    assert len(sample) == 100
    for j, label in enumerate(STRATA):
        selected = [row for row in sample if row["stratum"] == label]
        assert len(selected) == 25
        assert [row["va"] - 100 * j for row in selected] == [*range(0, 48, 2), 49]
        assert all(row["population"] == 50 for row in selected)


def test_boundary_and_size_before_va():
    rows = stratified_sample(enumerate([64, 1, 256, 65, 1024, 257, 4096, 1025]), 2)
    assert [row["size"] for row in rows] == [1, 64, 65, 256, 257, 1024, 1025, 4096]
    with pytest.raises(ValueError, match="'complex': 24"):
        stratified_sample([(1, 1025)])


@pytest.mark.parametrize("bad", [[(1, 0)], [(-1, 2)], [(1, 2), (1, 1025)], [(2, 1.5)], [(True, 2)]])
def test_corrupt_input_precedes_sampling(bad):
    with pytest.raises(ValueError, match="invalid or duplicate"):
        stratified_sample(bad)


def test_multi_extent_does_not_count_gaps_or_include_out_of_scope_entries():
    groups = body_ranges(["10 1a 22", "10 10 16", "20 20 21"], 16, 32, 20)
    assert groups == {16: [(16, 22), (26, 32)]}
    for bad in ["10 12 14", "10 10 13", "10 10 10", "10 10 26", "10 10"]:
        with pytest.raises(ValueError):
            body_ranges([bad], 16, 32, 20)
    with pytest.raises(ValueError, match="overlap"):
        body_ranges(["10 10 16", "10 14 18"], 16, 32, 20)


def test_ledger_attribution_requires_evidence():
    assert provenance(None) == "missing"
    assert provenance(dict(status="stale", readable_by="machine")) == "not readable"
    assert provenance(dict(status="readable")) == "unknown"
    assert provenance(dict(status="readable", attempts=[{}], model="demo")) == "untagged with agent history"
    for label in ("machine", "agent"):
        assert provenance(dict(status="readable", readable_by=label, model="demo")) == label


def test_static_lift_and_refusal_histogram():
    # One byte load, one unimplemented word, one branch outside its body.
    data = words(0x6040, 11, 9, 0xFFFF, 0xA010, 9)
    groups = {16: [(16, 22)], 22: [(22, 24)], 24: [(24, 28)]}
    rows = [dict(va=va, stratum="small") for va in groups]
    inputs = lift_rows(rows, groups, data, 16, {"00000010": dict(status="readable", readable_by="machine")})
    units = []
    report = benchmark(rows, inputs, units.append)
    result = json.loads(json.dumps(report, allow_nan=False))["summary"]["all"]
    assert result["n"] == 3 and result["lifted"] == 1
    assert result["opcodes"] == {str(0xFFFF): 1}
    assert result["no_word"] == 1
    assert result["refusals"] == {"unsupported_opcodes": 2}
    assert result["ledger"] == {"machine": 1, "missing": 2}
    assert result["structs"] == result["fields"] == 1 and not result["linked"]
    assert len(units) == 1 and "int8_t field_0x00;" in units[0] and "->field_0x00" in units[0]
    cold = result["cold"]
    assert cold["compiled"] == cold["emitted"] == 1
    assert cold["m1"] == cold["clean"] == 0 and cold["lint"]["placeholder"] == 1
    assert cold["cast_ratio"] == cold["goto_ratio"] == [0, 0]
    assert all(cold[key][1] >= cold[key][0] >= 0 for key in ("total_ms", "compile_ms"))


def test_register_argument_links_caller_and_callee():
    # bsr 0x18 with r4 read in its delay slot. Callee uses the same object.
    data = words(0xB002, 0x6040, 11, 9, 0x6041, 11, 9)
    groups = {16: [(16, 24)], 24: [(24, 30)]}
    rows = [dict(va=va, stratum="small") for va in groups]
    result = benchmark(rows, lift_rows(rows, groups, data, 16, {}), lambda _: None)
    total = result["summary"]["all"]
    assert total["lifted"] == 2
    assert total["flows"] == 1
    assert total["linked"] == total["structs"] == total["fields"] == 1


@pytest.mark.plant
def test_sparse_callee_keeps_abi_slot():
    caller = lift_sh4(0x1000, words(0xB010, 0x6563, 11, 9))
    callee = lift_sh4(0x1024, words(11, 0x6052))
    summary = sh_summary(caller, {callee.va: callee})
    assert callee.param_regs == ("r4", "r5")
    assert [(c.caller_var, c.callee_param_idx) for c in summary.calls] == [("r6", 1)]


@pytest.mark.plant
@pytest.mark.parametrize("code", [plants.OVERLAP, plants.INT_FLOAT])
def test_unified_field_storage_controls_loads_and_stores(code):
    fn = lift_sh4(0x1000, code)
    summary = sh_summary(fn, {})
    header, source, declared = emit_one(fn.va, fn, unify_subgraph([summary]))
    assert declared == {"sub_1000"}
    assert "local1 = *(int32_t *)((uintptr_t)obj + 8);" in source
    if code == plants.OVERLAP:
        assert "unsigned char field_0x08[0x04];" in header
        assert "->field_0x08" not in source and "*(int16_t *)" in source
    else:
        assert "float field_0x08;" in header and "obj->field_0x08 = (float)value;" in source
        assert "float fr4" in header and "float value" in source
        if hasattr(summary, "param_types"):
            assert summary.param_types == ("int32_t", "float")


def test_paired_pseudocode_and_independent_gates():
    texts = {
        1: "int load(int *rcx) {\n return *(int *)(rcx + 4);\n}",
        2: "int owner(int *arg1) {\n return load(arg1);\n}",
        3: "int sub_abc(void) {\n return 1;\n}",
        4: "int plain(void) {\n return 0;\n}",
    }
    rows = [dict(va=i, front_ms=3, stratum=STRATA[i-1]) for i in texts]
    units = []

    def compile_stub(unit):
        units.append(unit)
        if "plain(" in unit:
            return "candidate.c(7): error C1234: failed\ncandidate.c(8): error C1234: again"

    result = benchmark(rows, texts, compile_stub, pe=True)
    summary = json.loads(json.dumps(result, allow_nan=False))["summary"]
    total = summary["all"]
    assert len(units) == 8
    assert total["linked"] == total["fields"] == total["structs"] == 1
    assert summary["medium"]["linked"] == summary["small"]["linked"] == 1
    assert total["raw"]["lint"]["raw register"] == 1
    assert total["raw"]["lint"]["cast ratio"] == 1
    cold = total["cold"]
    assert cold["emitted"] == 4 and cold["compiled"] == cold["clean"] == 3
    assert cold["m1"] == 2 and cold["lint"] == {"placeholder": 1}
    assert cold["errors"] == {"C1234": 1}
    assert cold["examples"]["C1234"].endswith("failed")
    assert cold["cast_ratio"] == cold["goto_ratio"] == [0, 0]
    assert cold["total_ms"][0] >= 3 and cold["compile_ms"][0] >= 0


def test_refused_pair_and_nearest_rank():
    rows = [dict(va=1, front_ms=4, stratum="small"),
            dict(va=2, front_ms=5, stratum="medium", refusal="no pseudocode")]
    report = benchmark(rows, {1: "return 1;"}, lambda _: None, pe=True)
    total = report["summary"]["all"]
    assert total["raw"]["emitted"] == 1 and total["cold"]["emitted"] == 0
    assert total["paired"]["raw"]["m1"] == 0 and len(total["refusals"]) == 2
    assert total["cold"]["cast_ratio"] is None
    assert distribution(range(1, 21)) == [10.5, 19]


def _forwarded_pair():
    # bsr 0x18; nop; rts; nop. Only the helper reads r4, as an object pointer.
    data = words(0xB002, 9, 11, 9, 0x6041, 11, 9)
    rows = [dict(va=16, stratum="small", population=2)]
    groups = {16: [(16, 24)], 24: [(24, 30)]}
    return rows, lift_rows(rows, groups, data, 16, {})


def test_one_hop_links_unsampled_helper_without_changing_root_scores():
    rows, inputs = _forwarded_pair()
    assert set(inputs) == {16, 24} and inputs[16].param_regs == ("r4",)
    units = []
    report = benchmark(rows, inputs, units.append)
    total = report["summary"]["all"]
    assert report["helper_vas"] == [24] and rows[0]["helpers"] == [24]
    assert total["linked"] == total["structs"] == total["fields"] == total["flows"] == 1
    assert total["root_linked"] == total["root_structs"] == total["root_fields"] == 1
    assert len(rows) == total["n"] == total["lifted"] == len(units) == 1
    assert total["population"] == 2 and total["ledger"] == {"missing": 1}
    assert total["cold"]["clean"] == total["cold"]["m1"] == 0
    assert total["cold"]["clean_declared"] == total["cold"]["m1_declared"] == 1
    assert total["cold"]["lint_declared"] == {}


@pytest.fixture(scope="module")
def strict():
    compiler = find_visual_cpp()
    if not compiler or not (compiler.parent.parent / "x86/cl.exe").is_file():
        pytest.skip("MSVC x86 unavailable")
    return msvc_strict_compiler(compiler.parent.parent / "x86/cl.exe")


def test_linked_cold_prototype_compiles_with_strict_msvc(strict):
    _, inputs = _forwarded_pair()
    unified = unify_subgraph([sh_summary(fn, inputs) for fn in inputs.values()])
    header, source, declared = emit_one(16, inputs[16], unified)
    assert isinstance(declared, frozenset) and declared == {"sub_10", "sub_18"}
    prototype = "extern int sub_18(struct Struct_00000010 * r4);"
    assert header.count(prototype) == 1 and "extern" not in source
    assert strict(header + source) is None
    assert "C4013" in strict(header.replace(prototype, "") + source)
    header, source, declared = emit_one(24, inputs[24], unified)
    assert declared == {"sub_18"} and strict(header + source) is None


@pytest.mark.parametrize("addr,data,kind", [
    (0x1008, words(0xB002, 0x6563, 11, 9, 11, 0x6052), "int"),
    (0x1010, words(0xD101, 0x412B, 9, 9, 0x1010, 0, 0, 0, 0xF09D, 11, 0xF040), "float"),
    (0x1010, words(0xD101, 0x412B, 9, 9, 0x1010, 0, 0, 0, 11, 9), "void"),
])
def test_cold_callee_abi_strict_msvc(strict, addr, data, kind):
    groups = {0x1000: [(0x1000, 0x1008)], addr: [(addr, 0x1000 + len(data))]}
    inputs = lift_rows([dict(va=0x1000)], groups, data, 0x1000, {})
    assert inputs[0x1000].return_kind == inputs[addr].return_kind == kind
    unified = unify_subgraph([sh_summary(fn, inputs) for fn in inputs.values()])
    header, source, _ = emit_one(0x1000, inputs[0x1000], unified)
    target_header, target, _ = emit_one(addr, inputs[addr], unified)
    assert header.count("extern ") == 1 and "extern " not in source
    if kind == "int":
        assert "extern int sub_1008(int32_t r4, struct Struct_00001000 * r5);" in header
        assert "sub_1008(param, param3)" in source and "(void)param2;" in source
        assert "(void)param;" in target and "obj->field_0x00" in target
    elif kind == "float":
        assert "extern float sub_1010(float fr4);" in header
        assert "float local1;" in source and "local1 = sub_1010(value);" in source
    else:
        assert "extern void sub_1010(void);" in header and "return;" in source
    assert strict(header + source) is None
    assert strict(target_header + target) is None


def test_recursive_void_and_fsca_strict_msvc(strict):
    code = words(0x2448, 0x8901, 0xBFFC, 0x6442, 11, 9)
    fn = lift_sh4(0x1000, code, return_kind="void")
    text = emit_semantic_c(fn)
    assert "extern" not in text and text.count("sub_1000(") == 2
    assert strict(text) is None
    renamed = emit_semantic_c(fn, "walk")
    assert renamed.count("walk(") == 2 and "sub_1000" not in renamed
    assert strict(renamed) is None
    assert strict(emit_semantic_c(lift_sh4(0x1000, words(0x445A, 0xF0FD, 11, 9)))) is None


def test_helper_only_layout_does_not_count_as_root_evidence():
    texts = {0x100: "int sub_100(void) {\n return sub_200(0);\n}",
             0x200: "int sub_200(int *arg1) {\n return *(int *)(arg1 + 4);\n}"}
    rows = [dict(va=0x100, stratum="small", front_ms=0)]
    summary = benchmark(rows, texts, lambda _: None, pe=True)["summary"]
    for key in ("small", "all"):
        counts = summary[key]
        assert counts["structs"] == counts["fields"] == 1 and counts["flows"] == 0
        assert counts["root_structs"] == counts["root_fields"] == counts["root_linked"] == 0


@pytest.mark.plant
def test_one_hop_stops_before_grandchild_and_no_fallback_exemption():
    data = words(0xB002, 9, 11, 9, 0xB002, 9, 11, 9, 11, 9)
    groups = {16: [(16, 24)], 24: [(24, 32)], 32: [(32, 36)]}
    rows = [dict(va=16, stratum="small")]
    inputs = lift_rows(rows, groups, data, 16, {})
    assert set(inputs) == {16, 24} and inputs[24].callees == {32}
    rows = [dict(va=24, stratum="small", front_ms=0)]
    units = []
    report = benchmark(rows, {24: inputs[24]}, units.append)
    cold = report["summary"]["all"]["cold"]
    assert "extern int32_t sub_20(void);" in units[0]
    assert cold["compiled"] == 1 and cold["m1"] == cold["m1_declared"] == 0
    assert rows[0]["cold"]["violations_declared"] == ("placeholder sub_20",)


def test_pe_one_pool_bounded_sorted_frontier_and_real_helper_flow(monkeypatch):
    visits = []
    texts = {
        0x100: "int sub_100(int *arg1) {\n return sub_3A0() + sub_200(arg1) + sub_200(arg1);\n}",
        0x110: 'int sub_110(void) {\n /* sub_111() */ puts("sub_112()"); // sub_113()\n'
               ' p->sub_114(); return sub_115() + sub_400() + sub_100(0);\n}',
        0x200: "int sub_200(int *arg1) {\n sub_120(); return *(int *)(arg1 + 4);\n}",
        0x3A0: "int sub_3a0(void) {\n return 1;\n}",
    }

    class Pool:
        def __init__(self, home, tool, workers):
            assert workers == 1

        def ensure_imported(self, path):
            visits.append("import")
            return "digest"

        def decompile_function(self, path, va, *, digest):
            assert digest == "digest"
            visits.append(va)
            return SimpleNamespace(pseudocode=texts[va], status="complete")

    extents = [(va, 8) for va in (*texts, 0x111, 0x112, 0x113, 0x114, 0x120, 0x400)]
    monkeypatch.setattr(benchmark_pe, "ZwordPool", Pool)
    monkeypatch.setattr(benchmark_pe, "pe_extents", lambda _: extents)
    rows = [dict(va=va, stratum="small") for va in (0x110, 0x100)]
    inputs = benchmark_pe.decompile(None, None, rows, max_callees=2)
    assert visits == ["import", 0x110, 0x100, 0x200, 0x3A0]
    units = []
    report = benchmark(rows, inputs, units.append, pe=True)
    total = report["summary"]["all"]
    assert total["n"] == total["cold"]["emitted"] == total["raw"]["emitted"] == 2
    assert total["status"] == {"complete": 2} and len(units) == 4
    assert total["linked"] == 1 and report["helper_vas"] == [0x200, 0x3A0]
    assert units[-1].count("extern int sub_200(struct Struct_00000100 * arg1);") == 1
    assert "extern int sub_3a0(void);" in units[-1]
    assert "sub_3a0()" in units[-1] and "sub_120" not in units[-1]
    assert total["cold"]["m1_declared"] == 1


@pytest.mark.plant
def test_pe_partial_diagnostics_and_declared_scores_remain_separate():
    texts = {
        1: "int sub_1(void) {\n return sub_4();\n}",
        2: "int sub_2(void) {\n return sub_9(eax);\n}",
        3: "int sub_3(void) {\n return missing;\n}",
        4: "int sub_4(void) {\n return 1;\n}",
    }
    rows = [dict(va=va, stratum="small", front_ms=0, status="complete" if va == 1 else "partial")
            for va in (1, 2, 3)]

    def compile_stub(unit):
        if "missing" in unit:
            return "error C2065: 'missing': undeclared identifier"

    report = benchmark(rows, texts, compile_stub, pe=True)
    total = json.loads(json.dumps(report, allow_nan=False))["summary"]["all"]
    assert total["status"] == {"complete": 1, "partial": 2}
    assert total["flows"] == 0  # An unmapped target supplies no interprocedural evidence.
    complete, partial = (total["by_status"][s] for s in ("complete", "partial"))
    assert complete["n"] == complete["cold"]["compiled"] == complete["cold"]["m1_declared"] == 1
    assert complete["cold"]["m1"] == complete["raw"]["m1_declared"] == 0
    assert partial["n"] == partial["raw"]["emitted"] == partial["cold"]["emitted"] == 2
    assert partial["cold"]["lint_declared"] == {"placeholder": 1, "raw register": 1}
    assert partial["cold"]["errors"] == {"C2065": 1}
    assert partial["cold"]["compiled"] == partial["cold"]["clean_declared"] == 1
    assert partial["cold"]["m1_declared"] == partial["cold"]["m1"] == 0


def test_pe_self_call_and_helper_only_struct_compile_once_declared():
    compiler = find_visual_cpp()
    if not compiler:
        pytest.skip("MSVC x64 unavailable")
    texts = {
        1: "int sub_1(int n) {\n if (n) return sub_1(n - 1);\n return sub_2(0);\n}",
        2: "int sub_2(int *arg1) {\n return *(int *)(arg1 + 4);\n}",
        3: "int sub_3(void) {\n return 1;\n}",
    }
    unified = unify_subgraph([benchmark_pe.extract(va, f"sub_{va}", text, {})
                              for va, text in texts.items()])
    header, source, declared = emit_one(1, texts[1], unified)
    assert declared == {"sub_1", "sub_2"} and header.count("sub_1(") == 1
    assert "struct Struct_00000002;" in header and "sub_3" not in header
    assert msvc_strict_compiler(compiler)(header + source) is None


@pytest.mark.plant
def test_invalid_recovered_register_name_retains_strict_and_compiler_diagnostics():
    rows = [dict(va=1, stratum="small", front_ms=0, status="partial")]
    units = []
    report = benchmark(rows, {1: "int eax(void) {\n return 0;\n}"}, units.append, pe=True)
    cold = report["summary"]["all"]["by_status"]["partial"]["cold"]
    assert len(units) == 2 and cold["compiled"] == 1
    assert cold["lint"] == {"raw register": 1}
    assert cold["m1_declared"] == cold["m1"] == 0


def test_two_hop_sampled_forwarding_and_non_tail_returns_compile_strict():
    data = words(0x4F22, 0xB003, 0xE400, 0x4F26, 11, 9,
                 0x4F22, 0xB003, 9, 0x4F26, 11, 9, 0x6042, 11, 9)
    groups = {0x1000: [(0x1000, 0x100C)], 0x100C: [(0x100C, 0x1018)], 0x1018: [(0x1018, 0x101E)]}
    rows = [dict(va=0x1000, stratum="small"), dict(va=0x100C, stratum="small")]
    hirs = lift_rows(rows, groups, data, 0x1000, {})
    assert hirs[0x100C].param_regs == ("r4",)
    unified = unify_subgraph([sh_summary(hirs[va], hirs) for va in sorted(hirs)])
    header, source, _ = emit_one(0x1000, hirs[0x1000], unified)
    assert "sub_100C(" in source and "0" in source
    code_fv = words(0x4F22, 0xB003, 9, 0x4F26, 11, 9, 0xF09D, 11, 9,
                    0x4F22, 0xB003, 9, 0x4F26, 11, 9, 11, 9)
    g2 = {0x1000: [(0x1000, 0x100C)], 0x100C: [(0x100C, 0x1012)],
          0x1012: [(0x1012, 0x101E)], 0x101E: [(0x101E, 0x1022)]}
    h2 = lift_rows([dict(va=0x1000, stratum="small"), dict(va=0x1012, stratum="small")], g2, code_fv, 0x1000, {})
    assert h2[0x1000].return_kind == "float" and h2[0x1012].return_kind == "void"
    u2 = unify_subgraph([sh_summary(h2[va], h2) for va in sorted(h2)])
    if compiler := find_visual_cpp():
        check = msvc_strict_compiler(compiler)
        assert check(header + source) is None
        for va in (0x1000, 0x1012):
            assert check("".join(emit_one(va, h2[va], u2)[:2])) is None
