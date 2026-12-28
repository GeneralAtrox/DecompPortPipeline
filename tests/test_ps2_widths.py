"""Cross-call integer width candidates require evidence at the use site."""
from matching.ps2_widths import inverted_flag, result_widths, wide_inputs


CALL = [("jal", 0x1230), ("nop",)]


def test_return_stored_as_doubleword():
    src = "int fn_1230(void *);\nint fn_1234(void *);\n"
    variants = list(result_widths(src, CALL + [("sd", 2, 16, 0)]))
    assert variants == [("stored", "long long" + src[3:])]
    for store in [("sw", 2, 16, 0), ("sd", 3, 16, 0), ("nop",)]:
        assert not list(result_widths(src, CALL + [store]))
    assert not list(result_widths(src, [CALL[0], ("sd", 2, 16, 0), ("nop",)]))


def test_compare_keeps_other_wide_temporaries():
    src = """long long fn_1230(void *);
int me_X(int a0) {
  long long t3;
  long long t4;
  t3 = fn_1230(&a0);
  return t3 == a0;
}
"""
    choices = dict(result_widths(src, CALL + [("bne", 16, 2, 800)]))
    assert choices["compared"] == "int" + src[9:]
    assert choices["compared_local"] == choices["compared"].replace("long long t3", "int t3")
    assert not list(result_widths(src, CALL + [("beq", 4, 5, 2)]))


def test_mixed_width_shift_and_call():
    src = """int fn_1230(long long, int);
int me_X(int a0, int a1) {
  return fn_1230((unsigned long long)a0 >> 1, a1);
}
"""
    variants = dict(wide_inputs(src, [("dsrl", 3, 4, 1)]))
    assert variants["input"] == src.replace("int a0", "long long a0")
    assert variants["input_call"] == variants["input"].replace("long long, int", "int, int")
    assert not list(wide_inputs(src, [("dsrl", 3, 5, 1)]))


def test_inverted_boolean_only():
    text = "int me_X(int a0) {\n  bool t1;\n  t1 = a0 != 0;\n  return t1 ^ 1;\n}\n"
    assert list(inverted_flag(text)) == [
        text.replace("int me_X", "bool me_X").replace("t1 ^ 1", "!t1")]
    assert not list(inverted_flag(text.replace("bool t1", "int t1")))
    assert not list(inverted_flag(text.replace("  bool", "  return 2;\n  bool")))
