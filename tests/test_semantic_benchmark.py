"""Deterministic populations and paired, static semantic benchmark controls."""
import json

import pytest

from matching.semantic import lift_sh4, semantic_plants as plants
from matching.semantic.benchmark import (
    STRATA, benchmark, body_ranges, emit_one, lift_rows, provenance, sh_summary, stratified_sample,
)
from matching.semantic.benchmark_pe import distribution
from matching.semantic.semantic_plants import words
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
    data = words(0x6040, 11, 9, 0xF06D, 0xA010, 9)
    groups = {16: [(16, 22)], 22: [(22, 24)], 24: [(24, 28)]}
    rows = [dict(va=va, stratum="small") for va in groups]
    inputs = lift_rows(rows, groups, data, 16, {"00000010": dict(status="readable", readable_by="machine")})
    units = []
    report = benchmark(rows, inputs, units.append)
    result = json.loads(json.dumps(report, allow_nan=False))["summary"]["all"]
    assert result["n"] == 3 and result["lifted"] == 1
    assert result["opcodes"] == {str(0xF06D): 1}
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
    assert callee.param_regs == ("r5",)
    assert [(c.caller_var, c.callee_param_idx) for c in summary.calls] == [("r6", 0)]


@pytest.mark.plant
@pytest.mark.parametrize("code", [plants.OVERLAP, plants.INT_FLOAT])
def test_unified_field_storage_controls_loads_and_stores(code):
    fn = lift_sh4(0x1000, code)
    summary = sh_summary(fn, {})
    header, source = emit_one(fn.va, fn, unify_subgraph([summary]))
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
