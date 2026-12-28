"""Synthetic control-flow cases for PS2 candidate emission."""
from types import SimpleNamespace as NS

import pytest

from matching.ps2_emit import external_arrays, label_body, volatile_words


def node(kind, **kwargs):
    return NS(kind=kind, st=[], **kwargs)


def body(nodes, defaults=None):
    renderer = NS(cond=str, ex=lambda x: (x, "i"))
    return label_body(NS(N=nodes, defs=defaults or {}, R=renderer, stmt=lambda s: s[1]))


def test_backedge_and_shared_default():
    head, exit_node = node("go"), node("ret")
    switch = node("sw", c="x", vals=None, base=5, cases=[head, exit_node, head])
    head.T = switch
    assert body([head, switch, exit_node], {id(switch): exit_node}) == [
        "L0: ;", "L1: ;", "switch (x) {", "case 5: goto L0;", "case 6: goto L2;",
        "case 7: goto L0;", "default: goto L2;", "}", "L2: ;", "return;",
    ]


def test_nonadjacent_false_branch():
    left, right = node("ret"), node("ret")
    right.st = [("ret", "return 1;")]
    branch = node("br", T=left, F=right, c="x")
    code = body([branch, left, right])
    assert code[1:3] == ["if (x) goto L1;", "goto L2;"]
    assert code[-1] == "return 1;"


def test_sparse_switch_requires_default_and_unique_values():
    end = node("ret")
    switch = node("sw", c="index", vals=[-1, 42], cases=[end, end])
    with pytest.raises(ValueError, match="missing block"):
        body([switch, end])
    default = {id(switch): end}
    assert "case -1: goto L1;" in body([switch, end], default)
    switch.vals = [1, 1]
    with pytest.raises(ValueError, match="invalid switch"):
        body([switch, end], default)


def test_external_extent_and_identity():
    src = "extern struct { int m0; char tail[64]; } D1_abc;\nreturn D1_abc.m0 + D1_abc0.m0;"
    candidate = external_arrays(src)
    assert "extern struct T_D1_abc D1_abc[];" in candidate
    assert "return D1_abc[0].m0 + D1_abc0.m0;" in candidate
    assert external_arrays(candidate) == candidate


def test_only_known_word_registers():
    text = "extern struct { int m0; char tail[64]; } Do_1000;\nreturn Do_1000.m0;"
    assert volatile_words(text, {0x2000}) == text
    assert "volatile int *)0x1000u" in volatile_words(text, {0x1000})
    assert volatile_words(text + " use(&Do_1000);", {0x1000}) == text + " use(&Do_1000);"
    with pytest.raises(ValueError):
        volatile_words(text, {1})


def test_binary_local_types_are_candidates_only():
    from matching.ps2_emit import scalar_variants
    src = "int me_X() {\n  int t1;\n  t1 = 1;\n  t1 = 0;\n  return t1;\n}"
    variants = list(scalar_variants(src))
    assert any("bool me_X()" in v and "t1 = true;" in v for v in variants)
    assert not list(scalar_variants(src.replace("t1 = 0;", "t1 = 3;")))
    assert not list(scalar_variants(src.replace("return t1;", "use(&t1); return t1;")))


def test_byte_store_and_pointer_reload():
    from matching.ps2_emit import reload_variants, scalar_variants
    src = "struct A { signed char m1; };\na->m1 = 128;"
    assert next(scalar_variants(src)).startswith("struct A { unsigned char m1;")
    decl = "extern struct T_D_100 D_100[];\n"
    assert not list(reload_variants(decl + "use(D_100[0].m0->a);"))
    alt = next(reload_variants(decl + "use(D_100[0].m0->a); use(D_100[0].m0);"))
    assert alt.startswith("extern volatile struct T_D_100 D_100[];")
