from types import SimpleNamespace as Obj

import pytest

from matching.ps2_switch import (
    boolean_flags, bounded_cases, byte_index, direct_selectors, field_addresses, region_switch,
)


def example():
    nodes = [Obj(lab=False, kind="ret") for _ in range(5)]
    sw, a, b, follow, default = nodes
    sw.kind, sw.c, sw.base, sw.vals = "sw", "expr", 4, []
    sw.cases = [a, a, default, b]
    em = Obj(N=nodes, idx={id(n): i for i, n in enumerate(nodes)}, defs={id(sw): default},
             R=Obj(ex=lambda c: (c, "int")), ctx=[], at=lambda j, hi, f: nodes[j],
             gen=lambda j, end, f, _: [f"return {j};"])
    return em, follow


def test_shared_default_without_reindexing():
    em, follow = example()
    idx = em.idx.copy()
    out = []
    assert region_switch(em, 0, 3, follow, out, None) == 3
    assert out == ["switch (expr) {", "case 4:", "case 5:", "return 1;", "case 7:",
                   "return 2;", "default:", "goto L4;", "}"]
    assert em.idx == idx and em.N[4].lab and not em.ctx


def test_external_edge_precedes_fallthrough():
    em, follow = example()
    em.N[2].kind = "go"
    em.N[0].cases[0] = em.N[3]
    out = []
    region_switch(em, 0, 3, follow, out, None)
    assert out.index("goto L4;") < out.index("case 5:")
    assert "goto L3;" in out and follow.lab
    em.N[0].vals = [1, 1, 2, 3]
    with pytest.raises(ValueError):
        region_switch(em, 0, 3, follow, [], None)


def test_direct_nested_calls_keep_positions():
    text = ("  int t1;\n  int t2;\n  t1 = fn_abc(a0);\n  switch (t1) {\n"
            "  case 0:\n  t2 = fn1_aaa(a1);\n  switch (t2) {\n  }\n  }\n")
    assert direct_selectors(text) == ("  switch (fn_abc(a0)) {\n  case 0:\n"
                                      "  switch (fn1_aaa(a1)) {\n  }\n  }\n")
    assert "int t1;" in direct_selectors(text + "  return t1;\n")


def test_bound_is_local_to_switch():
    text = "  switch (x) {\n  case 0:\n  switch (y) {\n  case 7:\n  }\n  case 3:\n  }\n"
    assert not list(bounded_cases(text, [("sltiu", 1, 2, 9)]))
    src, = bounded_cases(text, [("sltiu", 1, 3, 5)])
    assert src.endswith("  case 3:\n  case 4: break;\n  }\n")


def test_boolean_immediate():
    text = "  int t1;\n  t1 = 0;\n  t1 = 1;\n  if (t1 != 0) {\n"
    src, = boolean_flags(text, [("daddiu", 16, 0, 1)])
    assert "bool t1;" in src and "if (t1)" in src
    assert not list(boolean_flags(text, [("addiu", 16, 0, 1)]))


def test_field_address_lifetime():
    text = "struct S_t1 { int m8; };\n  struct S_t1 *t1;\n" + "  if (t1->m8 != 0) {\n  }\n"*2
    src, = field_addresses(text, [("addiu", 5, 3, 8)])
    assert src.count("if (*fieldPtr") == 2
    assert not list(field_addresses(text, [("addiu", 5, 29, 8)]))


def test_byte_layout():
    text = ("struct S_t1 { struct S_idx *mc; char padd[3]; };\n"
            "struct S_idx { char pad0[24]; unsigned char m18[4]; };\n  return t1->mc->m18[t2];")
    src, = byte_index(text, [("lbu", 2, 3, 12)])
    assert "unsigned char mc;" in src and "(t2 + t1->mc + 24)" in src
    assert not list(byte_index(text, [("lw", 2, 3, 12)]))
