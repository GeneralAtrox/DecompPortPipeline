"""Verify both arms and shared statements of EE unsigned conversions."""
import pytest

from matching.ps2_unsigned import unsigned_conversions


HEAD = """  float t2;
  if (2.1474836e+09f > t2) {
"""
HIGH = "(int)(t2 - 2.1474836e+09f) | (int)0x80000000;"
RETURN = HEAD + "  return (int)t2;\n  }\n  return " + HIGH
STORE = HEAD + """  a0->mc = (int)t2;
  t3 = a0->m8;
  } else {
  a0->mc = """ + HIGH + """
  t3 = a0->m8;
  }"""


def test_return_and_member():
    result, = unsigned_conversions(RETURN)
    assert result == "  float t2;\n  return (unsigned int)t2;"
    store, = unsigned_conversions(STORE)
    assert store == "  float t2;\n  a0->mc = (unsigned int)t2;\n  t3 = a0->m8;"


def test_individual_and_combined():
    options = list(unsigned_conversions(STORE + "\n" + RETURN.replace("t2", "t5")))
    assert [s.count("(unsigned int)") for s in options] == [1, 1, 2]


@pytest.mark.parametrize("src", [
    RETURN.replace("float", "int"),
    RETURN.replace("80000000", "80000001"),
    RETURN.replace("t2 -", "t1 -"),
    RETURN.replace(" > ", " >= "),
    STORE.replace("a0->mc", "a0->m4", 1),
    STORE.replace("m8", "m4", 1),
    STORE.replace("  t3 = a0->m8;\n", "", 1),
])
def test_skip_unrelated_branches(src):
    assert not list(unsigned_conversions(src))
