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


def test_final_store_only_drops_unassigned_result():
    from matching.ps2_unsigned import final_unsigned_store

    src = ("int me_X(S *a0) {\n  int t9;\n" + HEAD +
           "  a0->m4 = (int)t2;\n  return t9;\n  }\n  a0->m4 = " +
           HIGH + "\n  return t9;\n}\n")
    result, = final_unsigned_store(src)
    assert result == "void me_X(S *a0) {\n  float t2;\n  a0->m4 = (unsigned int)t2;\n}\n"
    for bad in [src.replace("int t9;", "int t9;\n  t9 = 1;"),
                src.replace("return t9;", "return t3;", 1),
                src.replace("a0->m4", "a0->m8", 1),
                src.replace("int t9;", "int t9;\n  if (!a0) return 0;")]:
        assert not list(final_unsigned_store(bad))


def test_unsigned_to_float_requires_identical_rounded_halves():
    half = "(float)(((unsigned int)t2 >> (unsigned int)1) | (t2 & 1))"
    src = ("  int t2;\n  float t3;\n  if (t2 >= 0) {\n  t3 = (float)t2;\n"
           "  } else {\n  t3 = (" + half + " + " + half + ");\n  }")
    result, = unsigned_conversions(src)
    assert result.endswith("  t3 = (float)(unsigned int)t2;")
    assert not list(unsigned_conversions(src.replace("& 1", "& 2", 1)))
    assert not list(unsigned_conversions(src.replace(">= 0", "> 0")))
