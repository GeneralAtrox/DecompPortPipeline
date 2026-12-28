"""EE outgoing slots, signed temporaries and branch ladders."""
import pytest

from matching.ps2_outgoing import (
    adjacent_values, narrow_comparisons, outgoing_constants, signed_halves, switch_ladders,
)


SRC = """int fn_1234(int, int, int, int, int, int, int, int);
void me_X() {
  fn_1234(1, 2, 3, 4, 5, 6, nested(a,b), 8);
}
"""
CALL = [("jal", 0x1234), ("nop",)]
STORE = [("addiu", 2, 0, 42), ("sd", 2, 29, 0)]


def test_outgoing_stack_order_including_delay_slot():
    code = STORE + [CALL[0], ("sd", 0, 29, 8)]
    result, = outgoing_constants(SRC, code)
    assert "nested(a,b), 8, 42, 0);" in result
    assert result.splitlines()[0].count("int") == 11


@pytest.mark.parametrize("prefix", [
    [("sd", 0, 29, 8)], STORE + STORE, STORE + [("beq", 2, 0, 42), ("nop",)],
    [("sd", 2, 29, 0)], [("sw", 0, 29, 0)], STORE + CALL,
])
def test_ambiguous_slots(prefix):
    assert not list(outgoing_constants(SRC, prefix + CALL))


def test_sign_extension_preserves_unrelated_uses():
    src = "  long long t3;\n  t3 = (long long)t2 << 48;\n  f(((long long)t3 >> 48));\n"
    assert list(signed_halves(src)) == ["  int t3;\n  t3 = (short)t2;\n  f(t3);\n"]
    assert not list(signed_halves(src+"  g(t3);\n"))


def test_direct_narrow_result():
    src = ("int fn_1234(int);\n  int t1;\n  t1 = fn_1234(1);\n"
           "  if ((unsigned short)t1 != 2) {\n  }\n")
    assert list(narrow_comparisons(adjacent_values(src))) == [
        "unsigned short fn_1234(int);\n  if (fn_1234(1) != 2) {\n  }\n"]
    assert adjacent_values(src+"  f(t1);\n") == src+"  f(t1);\n"


def test_switch_contains_nested_default():
    src = """  if (a1 != 2) {
  if (a1 != 3) {
  if (a1 != 1) {
  if (t1) {
  f();
  }
  } else {
  g();
  }
  } else {
  h();
  }
  } else {
  i();
  }
"""
    converted, = switch_ladders(src)
    assert converted.startswith("  switch (a1) {\n  default:\n  if (t1)")
    assert converted.count("break;") == 3
    assert "case 3:\n  h();" in converted
    assert not list(switch_ladders(src.replace("!= 1", "!= 3")))
    assert not list(switch_ladders(src.replace("g();", "break;")))
    assert not list(switch_ladders(src.replace("g();\n  }", "g();\n  }\n  extra();")))
