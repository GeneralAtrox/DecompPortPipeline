"""Mixed argument scheduling in generated PS2 translation units."""
import pytest

from matching.ps2_mixed import align_definition, mixed_arguments, reconcile_float_calls


def test_order_changes_all_uses_including_nested_expressions():
    src = """int fn_123abc(void *, int, float);
void me_X() {
  fn_123abc(t0, index(a, b), (float)t1);
  t3 = other(fn_123abc(a0, t4, values[map(a, b)]));
}
"""
    variants = list(mixed_arguments(src))
    assert len(variants) == 2
    name, order, body = variants[0]
    assert name == "fn_123abc" and order == (0, 2, 1)
    assert "int fn_123abc(void *, float, int);" in body
    assert "fn_123abc(t0, (float)t1, index(a, b))" in body
    assert "other(fn_123abc(a0, values[map(a, b)], t4))" in body


def test_preserve_both_register_orders():
    text = "void fn1_abc(float, int, float, int);\nvoid me_X() { fn1_abc(f0, a0, f1, a1); }"
    variants = list(mixed_arguments(text))
    assert len({z for _, _, z in variants}) == 5
    for _, order, z in variants:
        assert order.index(0) < order.index(2) and order.index(1) < order.index(3)
        assert order != (0, 1, 2, 3)
        assert z.rindex("f0") < z.rindex("f1") and z.rindex("a0") < z.rindex("a1")


@pytest.mark.parametrize("call", [
    "fn_abc(a0)", "fn_abc(a0, )", "fn_abc(a0, f0", "fn_abc(fn_abc(a0, f0), f1)",
    "fn_abc(a0, f0); use(&fn_abc)", 'fn_abc(key(","), f0)',
])
def test_skip_uncertain_signatures(call):
    assert not list(mixed_arguments(f"void fn_abc(int, float);\nvoid me_X() {{ {call}; }}"))


@pytest.mark.parametrize("types", ["float, float", "int, float, ...", "long long, float",
                                    "int, int, int, int, int, int, int, int, float"])
def test_skip_unsupported_abi(types):
    args = ", ".join("x" for _ in types.split(", "))
    assert not list(mixed_arguments(f"void fn_abc({types});\nvoid me_X() {{ fn_abc({args}); }}"))


def test_callee_alignment_preserves_names_and_integer_order():
    src = "int me_X(struct S_a0 *a0, unsigned char a1, int a2, float f0) { return a2; }"
    result = align_definition(src, "me_X", ["void *", "float", "int", "int"])
    assert result == "int me_X(struct S_a0 *a0, float f0, unsigned char a1, int a2) { return a2; }"
    assert align_definition(result, "me_X", ["void *", "float", "int", "int"]) == result
    assert align_definition(src, "me_X", ["int", "float", "void *", "int"]) is None


def test_no_definition_rewrite_with_other_references_or_unknown_types():
    src = "int me_X(int a0, float f0) { return a0; }"
    for body in (src + " use(&me_X);", src.replace("int a0", "long long a0")):
        assert align_definition(body, "me_X", ["float", "int"]) is None
    assert align_definition(src, "me_X", ["float", "float"]) is None
    assert align_definition(src, "me_X", ["float"]) is None

@pytest.mark.parametrize("use", [
    "fn_100abc(a, b, f0);", "fn_100abc(a);", "ref = fn_100abc;",
    "fn_100abc(a, b", "fn_100abc(a, );",
])
def test_inconsistent_or_uncertain_float_calls_preserve_declaration(use):
    src = "int fn_100abc(int, int, float);\nfn_100abc(a, b);\n" + use
    assert reconcile_float_calls(src) == src


def test_consistent_float_omissions_across_multiple_callees():
    src = """int fn_100abc(int, int, float);
void * fno_123456(void *, float);
int fn2_120000(float);
void me_X() {
  fn_100abc(index(a, b), (int)fno_123456(t0));
  fn_100abc(a, b);
  fn2_120000();
}
"""
    expected = src.replace("int, int, float", "int, int").replace("void *, float", "void *")
    assert reconcile_float_calls(src) == expected
    assert reconcile_float_calls(expected) == expected
