"""Cold HIR layout, signature, held-out scoring and real compile-only ABI proofs."""
from dataclasses import replace
from itertools import permutations
from pathlib import Path

import pytest

from core.worker.sandbox_exec import SandboxExec
from modes.mode_c.plants_mode_c import find_visual_cpp
from modes.mode_c.semantic_gate import msvc_strict_compiler
from symbols.cold.hir_emit import LayoutScore, emit_unified_header, score_against_ground_truth
from symbols.cold.hir_plants import (
    EXACT, WRONG_OFFSET, WRONG_TYPE, abi_cases, call_chain, score_case, shifted_header, subobject,
)
from symbols.cold.hir_unify import (
    AllocSize, CallFlow, FieldAccess, FuncSummary, RecoveredField, RecoveredSig, VtableCall, VtableSlot,
    extract_from_pseudocode, unify_subgraph,
)


@pytest.mark.parametrize("arch,width", [
    ("x86-32", 4), ("x86-64", 8), ("SH-4", 4), ("PPC32", 4), ("MIPS", 4), ("ARM64", 8),
    ("x86_32", 4), ("x86_64", 8), ("sh4_le", 4), ("ppc_32_be", 4),
    ("mips_32_le", 4), ("arm_64_le", 8),
])
def test_cross_callee_identity_and_types(arch, width):
    chain = call_chain(arch)
    unified = unify_subgraph(chain)
    obj, = unified.structs
    assert obj.name == "Struct_00140010"
    assert obj.member_funcs == (0x140010, 0x140020, 0x140030)
    assert obj.fields == (RecoveredField(0, 4, "float"), RecoveredField(4, width, "ptr"),
                          RecoveredField(16, 4, "int"))
    assert obj.min_size == 20 and obj.alloc_size is None
    assert chain[2].accesses[0].is_store and not chain[0].accesses[0].is_store
    for s in chain:
        sig = unified.signatures[s.va]
        assert sig.params[-1] == (s.param_names[-1], "struct Struct_00140010 *")
        assert sig.params[:-1] == (("tag", "int"),) * (s.va == 0x140020)
    header = emit_unified_header(unified)
    assert "float start(struct Struct_00140010 * p);" in header
    assert "void end(struct Struct_00140010 * r);" in header
    for order in permutations(chain):
        assert emit_unified_header(unify_subgraph(order)) == header


@pytest.mark.plant
def test_nonzero_pointer_delta_must_not_alias():
    unified = subobject()
    parent, child = unified.structs
    assert unified.embedded == (CallFlow(1, 2, "p", 0, 32),)
    assert parent.fields == (RecoveredField(0, 4, "int"),)
    assert child.fields == (RecoveredField(0, 4, "float"),)
    assert unified.signatures[1].params[0][1] != unified.signatures[2].params[0][1]
    merged, = subobject(0).structs
    assert merged.fields == child.fields


@pytest.mark.plant
def test_scalar_arithmetic_never_seeds_structs_even_with_cycles():
    fib = extract_from_pseudocode(1, "fib", "float fib(float x, int n) { return step(x, n + 1); }",
                                  "x86_64", {"step": 2})
    step = extract_from_pseudocode(2, "step", "float step(float y, int m) { return fib(y, m + 1); }",
                                   "x86_64", {"fib": 1})
    assert fib.param_types == ("float", "int")
    assert fib.calls == (CallFlow(1, 2, "x", 0), CallFlow(1, 2, "n", 1, 1))
    unified = unify_subgraph([fib, step])
    assert not unified.structs and not unified.embedded and not unified.node_types
    assert unified.signatures[1].params == (("x", "float"), ("n", "int"))
    assert "float fib(float x, int n);" in emit_unified_header(unified)
    types = ("double", "int32_t", "uint32_t", "uint64_t", "int64_t", "unsigned int", "short", "size_t", "bool")
    params = tuple((f"v{i}", typ) for i, typ in enumerate(types))
    args = ", ".join(f"{typ} {name}" for name, typ in params)
    typed = extract_from_pseudocode(3, "typed", f"void typed({args}, unknown extra) {{}}", "x86")
    legacy = FuncSummary(4, "legacy", "x86", 4, ("n",))
    result = unify_subgraph([typed, legacy])
    assert result.signatures[3].params == params + (("extra", "uintptr_t"),)
    assert result.signatures[4].params == (("n", "uintptr_t"),)


@pytest.mark.plant
@pytest.mark.parametrize("root", ["load", "vcall", "allocation"])
def test_shifted_flow_needs_transitive_pointer_evidence(root):
    chain = [FuncSummary(i, f"fn{i}", "x86", 4, ("p",), calls=(CallFlow(i, i+1, "p", 0, off),))
             for i, off in enumerate((4, 0, 8), 1)]
    chain.append(FuncSummary(4, "last", "x86", 4, ("p",)))
    assert not unify_subgraph(chain).structs
    if root == "load":
        chain[-1] = replace(chain[-1], accesses=(FieldAccess(4, "p", 0, 4, "int", False),))
    elif root == "vcall":
        chain[1] = replace(chain[1], vcalls=(VtableCall(2, "p", 0, 4),))
    else:
        chain[0] = replace(chain[0], allocs=(AllocSize(1, "p", 32),))
    for order in (chain, chain[::-1]):
        result = unify_subgraph(order)
        assert [s.member_funcs for s in result.structs] == [(1,), (2, 3), (4,)]
        assert [c.offset_delta for c in result.embedded] == [4, 8]


@pytest.mark.plant
def test_byte_cast_memory_accesses_and_forwarding():
    result = extract_from_pseudocode(1, "f", """
        void f(void *arg1, void *p) {
            x = *(float*)((char*)arg1 + 0x10);
            *(uint32_t*)((uint8_t*)p + 8) = 5;
            *(int*)((uintptr_t)p + 4) += 1;
            *(int*)(uintptr_t)p = 0;
            use((char*)arg1 + 0x10, ((uint8_t*)p + 8), (uintptr_t)p + 4);
        }
    """, "arm64", {"use": 2})
    assert result.accesses == (FieldAccess(1, "arg1", 16, 4, "float", False),
                               FieldAccess(1, "p", 8, 4, "uint", True),
                               FieldAccess(1, "p", 4, 4, "int", True),
                               FieldAccess(1, "p", 0, 4, "int", True))
    assert result.calls == (CallFlow(1, 2, "arg1", 0, 16), CallFlow(1, 2, "p", 1, 8),
                            CallFlow(1, 2, "p", 2, 4))


@pytest.mark.plant
@pytest.mark.parametrize("bits", [8, 16, 32, 64])
def test_bus_helper_width_direction_offset_and_nested_arguments(bits):
    result = extract_from_pseudocode(1, "f", f"""
        wr{bits}(p + 0x20, rd{bits}(p + 8));
        rd{bits}(((uint8_t*)p + 4));
        wr{bits}((uintptr_t)p, x);
        rd{bits}(p + i); // no constant offset
    """, "sh4")
    assert result.param_names == ("p",)
    assert result.accesses == tuple(FieldAccess(1, "p", offset, bits // 8, "uint", store)
                                    for offset, store in [(32, True), (8, False), (4, False), (0, True)])


def test_fragment_allocations_array_and_direct_calls():
    s = extract_from_pseudocode(11, "f", """
        // *(float*)(arg1 + 4) = 5;
        p = (void*)malloc(0x40);
        q = operator_new(96);
        *(uint16_t*)(arg1 + 0x14) == 0;
        arg1[idx * 4 + 2] = 1;
        callee(arg1, arg1 + 0x10);
        other(x(a, b), arg1 + 4);
        unresolved(arg2);
    """, "aarch64", {"callee": 12, "other": 13})
    assert s.param_names == ("arg1", "arg2")
    assert s.allocs == (AllocSize(11, "p", 64), AllocSize(11, "q", 96))
    assert s.calls == (CallFlow(11, 12, "arg1", 0), CallFlow(11, 12, "arg1", 1, 16),
                       CallFlow(11, 13, "arg1", 1, 4))
    assert s.accesses == (FieldAccess(11, "arg1", 20, 2, "uint", False),
                          FieldAccess(11, "arg1", 2, 1, "bytes", True, 4))
    unified = unify_subgraph([s])
    assert unified.node_types[11, "arg1"].fields[0].stride == 4
    assert unified.node_types[11, "p"].alloc_size == 64
    assert len({o.name for o in unified.structs}) == 3


@pytest.mark.parametrize("arch,width", [("arm64", 8), ("mips", 4)])
def test_virtual_calls(arch, width):
    summary = extract_from_pseudocode(1, "f", f"""
        (*(void(**)(...))(*(uint{8*width}_t*)arg1 + {2*width:#x}))(arg1, g(a,b));
        (*(void(**)(...))(*(uint{8*width}_t*)(arg1 + 0x20) + 0x18))(arg1);
    """, arch)
    assert summary.vcalls == (VtableCall(1, "arg1", 0, 2 * width, 2),
                              VtableCall(1, "arg1", 32, 24, 1))
    obj, = unify_subgraph([summary]).structs
    assert obj.vtable_slots == (VtableSlot(0, 2, 2), VtableSlot(32, 24 // width, 1))
    assert obj.fields == (RecoveredField(0, width, "vptr"), RecoveredField(32, width, "vptr"))


def test_same_width_priority_stride_conflict_and_cycle():
    a, b, c = call_chain("x86")
    b = replace(b, accesses=b.accesses + (FieldAccess(b.va, "q", 4, 4, "float", True),))
    c = replace(c, calls=(CallFlow(c.va, a.va, "r", 0),),
                accesses=c.accesses + (FieldAccess(c.va, "r", 0, 4, "int", True),
                                       FieldAccess(c.va, "r", 16, 4, "bytes", False, 4),
                                       FieldAccess(c.va, "r", 16, 4, "int", False, 8)))
    assert unify_subgraph([c, a, b]).structs == unify_subgraph(call_chain("x86")).structs


def test_forwarded_allocation_combines_virtual_and_indexed_evidence():
    create = extract_from_pseudocode(1, "create", """
        static void *create(void) {
            obj = operator_new(0x40);
            inspect(obj);
            return obj;
        }
    """, "ppc32", {"inspect": 2})
    inspect = extract_from_pseudocode(2, "inspect", """
        inspect(obj) {
            (*(void(**)(...))(*(u32*)obj + 0x8))(obj);
            obj[i * 8 + 6] = 1;
            read(obj, (obj + 0x10));
        }
    """, "ppc32", {"read": 3})
    read = extract_from_pseudocode(3, "read", """
        static unsigned int read(void *outer, void *inner) {
            v = outer[j * 8 + 6];
            return *(uint*)inner;
        }
    """, "ppc32")
    result = unify_subgraph([read, inspect, create])
    parent, child = result.structs
    assert parent.member_funcs == (1, 2, 3) and parent.alloc_size == 64
    assert parent.vtable_slots == (VtableSlot(0, 2, 1),)
    assert parent.fields == (RecoveredField(0, 4, "vptr"), RecoveredField(6, 1, "bytes", 8))
    assert child.fields == (RecoveredField(0, 4, "uint"),)
    assert result.signatures[1].return_type == "void *"
    assert result.signatures[3].return_type == "unsigned int"
    assert result.signatures[3].params == (
        ("outer", "struct Struct_00000001 *"), ("inner", "struct Struct_00000003 *"))


@pytest.mark.plant
def test_reject_impossible_pointer_merges_and_partial_slots():
    a, b, c = call_chain("x86")
    with pytest.raises(ValueError, match="cross-ABI"):
        unify_subgraph([a, replace(b, pointer_size=8)])
    with pytest.raises(ValueError, match="another function"):
        unify_subgraph([replace(a, accesses=b.accesses), b])
    with pytest.raises(ValueError, match="invalid vtable slot"):
        unify_subgraph([replace(c, vcalls=(VtableCall(c.va, "r", 0, 3),))])


@pytest.mark.plant
def test_transitive_overlap_cannot_shorten_or_swallow_adjacent_field():
    s = FuncSummary(1, "f", "mips", 4, ("p",), tuple(
        FieldAccess(1, "p", offset, width, "uint", False)
        for offset, width in [(10, 2), (8, 4), (11, 4), (15, 1), (8, 1)]
    ))
    obj, = unify_subgraph([s]).structs
    assert obj.has_overlap and obj.fields == (
        RecoveredField(8, 7, "bytes", has_overlap=True), RecoveredField(15, 1, "uint"))


@pytest.mark.parametrize("width", [4, 8])
def test_only_gaps_are_padding(width):
    result = abi_cases(width)
    header = emit_unified_header(result, emit_static_asserts=False)
    assert "assert" not in header and "offsetof(" not in header
    assert result.structs[0].has_overlap
    assert "unsigned char field_0x08[0x04];" in header
    assert "unsigned char pad_0x01[0x07];" in header
    assert "pad_0x0A" not in header and "field_0x0A" not in header
    assert "unsigned char pad_0x0E[0x02];" in header
    assert ("pad_0x0C" in header) == (width == 4)
    assert "void * field_0x08;" in header and "double field_0x10;" in header


@pytest.mark.plant
def test_recovered_signatures_expose_emitted_names_and_resolve_collisions():
    unified = abi_cases(8)
    sig = unified.signatures[4]
    assert sig.name == "NS_packed" and sig.params == (("hir_class", "struct Struct_00000004 *"),)
    assert "int NS_packed(struct Struct_00000004 * hir_class);" in emit_unified_header(unified)
    assert (4, "class") in unified.node_types
    direct = RecoveredSig(1, "NS::packed", "int", (("class", "int"), ("hir_class", "float")))
    assert direct.name == sig.name and direct.params == (("hir_class", "int"), ("hir_class_2", "float"))
    summaries = [FuncSummary(i, name, "x86", 4) for i, name in enumerate(("1 fn", "NS::f", "NS_f"))]
    result = unify_subgraph(summaries[::-1])
    assert [s.name for s in result.signatures.values()] == ["hir_1_fn", "NS_f", "NS_f_2"]
    assert "int NS_f_2(void);" in emit_unified_header(result)


@pytest.mark.plant
@pytest.mark.parametrize("width", [4, 8])
@pytest.mark.parametrize("flags", [(), ("/TC", "/std:c11"), ("/TP",)])
def test_strict_msvc_header_accepts_exact_layout_and_rejects_shift(width, flags):
    compiler = find_visual_cpp()
    if compiler and width == 4:
        compiler = compiler.parent.parent / "x86/cl.exe"
    if not compiler or not compiler.is_file():
        pytest.skip("MSVC unavailable")
    strict = (msvc_strict_compiler(compiler, ("/W4", "/WX", *flags, "/c")) if flags
              else msvc_strict_compiler(compiler))
    header = emit_unified_header(abi_cases(width))
    assert strict(header) is None
    error = strict(shifted_header(header))
    assert error and ("Struct_00000001_field_0x0C" if flags else "C2118") in error, error


def test_allocation_size_survives_call_and_disagreement_is_conservative():
    result = score_case()
    obj, = result.structs
    assert obj.min_size == 20 and obj.alloc_size == 32
    assert "pad_0x14[0x0C]" in emit_unified_header(result)
    for sizes in ((4,), (32, 64)):
        s = FuncSummary(1, "f", "mips", 4, ("p",), (FieldAccess(1, "p", 8, 4, "float", True),),
                        allocs=tuple(AllocSize(1, "p", n) for n in sizes))
        obj, = unify_subgraph([s]).structs
        assert obj.alloc_size is None and obj.min_size == 12


def test_exact_and_partial_scores():
    result = score_case()
    assert score_against_ground_truth(result, {"hidden": EXACT}) == LayoutScore(1, 1, 1, 1)
    partial = {**EXACT, 24: (4, "float")}
    assert score_against_ground_truth(result, {"hidden": partial}) == LayoutScore(1, .75, 6/7, 1)
    assert score_against_ground_truth(result, {}) == LayoutScore(0, 0, 0, 0)
    assert score_against_ground_truth(unify_subgraph([]), {"hidden": EXACT}) == LayoutScore(0, 0, 0, 0)


@pytest.mark.plant
@pytest.mark.parametrize("truth,expected", [
    (WRONG_OFFSET, LayoutScore(2/3, 2/3, 2/3, 1)),
    (WRONG_TYPE, LayoutScore(1, 1, 1, 2/3)),
    ({**EXACT, 16: (2, "int")}, LayoutScore(1, 1, 1, 2/3)),
])
def test_separate_offset_and_type_errors(truth, expected):
    assert score_against_ground_truth(score_case(), {"held": truth}) == expected


@pytest.mark.plant
def test_assignment_cannot_claim_same_truth_twice():
    result = subobject()
    assert score_against_ground_truth(result, {"a": {0: (4, "int")}}) == LayoutScore(.5, 1, 2/3, 1)


def test_best_total_overlap_beats_greedy_assignment():
    result = unify_subgraph([
        FuncSummary(i, "f", "sh4", 4, ("p",), tuple(
            FieldAccess(i, "p", at, 4, "int", False) for at in offsets
        )) for i, offsets in enumerate(((0, 4, 8), (0, 4)))
    ])
    truth = {k: {at: (4, "int") for at in offsets}
             for k, offsets in [("a", (0, 4)), ("b", (4, 8))]}
    assert score_against_ground_truth(result, truth) == LayoutScore(.8, 1, 8/9, 1)


def _msvc(target):
    tools = Path("C:/Program Files/Microsoft Visual Studio")
    kits = Path("C:/Program Files (x86)/Windows Kits/10/Include")
    compilers = sorted(tools.glob(f"*/*/VC/Tools/MSVC/*/bin/Hostx64/{target}/cl.exe"))
    ucrt = sorted(kits.glob("*/ucrt/corecrt.h"))
    if not compilers or not ucrt:
        pytest.skip(f"MSVC {target} or UCRT unavailable")
    cl = compilers[-1]
    return [str(cl), "/nologo", "/c", "/W4", "/WX", "/I" + str(cl.parents[3] / "include"),
            "/I" + str(ucrt[-1].parent)]


@pytest.mark.plant
@pytest.mark.parametrize("target,width", [("x86", 4), ("x64", 8)])
@pytest.mark.parametrize("language", ["c", "cpp"])
def test_msvc_layout_and_rejection_of_shifted_overlap(work, target, width, language):
    command = _msvc(target)
    assertion = "_Static_assert" if language == "c" else "static_assert"
    source = work / f"abi.{language}"
    source.write_text(f"""
        #include "layout.h"
        #include "layout.h"
        {assertion}(sizeof(struct Struct_00000001) == 16, "allocation");
        {assertion}(offsetof(struct Struct_00000001, field_0x08) == 8, "alias");
        {assertion}(offsetof(struct Struct_00000001, field_0x0C) == 12, "after alias");
        {assertion}(offsetof(struct Struct_00000002, field_0x08) == 8, "pointer");
        {assertion}(offsetof(struct Struct_00000002, field_0x10) == 16, "double");
        {assertion}(offsetof(struct Struct_00000003_VTable, slot_2) == {2*width}, "primary");
        {assertion}(offsetof(struct Struct_00000003_VTable_0x10, slot_1) == {width}, "secondary");
        {assertion}(offsetof(struct Struct_00000004, field_0x01) == 1, "packed");
        {assertion}(sizeof(struct Struct_00000004) == 19, "extent");
    """, encoding="ascii")
    command.extend(["/std:c11" if language == "c" else "/std:c++17", source.name])

    def compile_only(text):
        (work / "layout.h").write_text(text, encoding="ascii")
        return SandboxExec.run(command, cwd=work, capture_output=True, timeout=45)

    header = emit_unified_header(abi_cases(width))
    good = compile_only(header)
    assert good.returncode == 0, good.stdout + good.stderr
    bad = compile_only(shifted_header(header))
    assert bad.returncode and b"after alias" in bad.stdout + bad.stderr, bad.stdout + bad.stderr
