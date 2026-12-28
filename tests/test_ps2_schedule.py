from matching.ps2_schedule import (
    adjacent_bounds, byte_cursor, byte_offset, flag_union, setter_candidates, store_parameters,
)


def test_strict_and_inclusive_bounds():
    text = "if (a < 10) x = b >= 10;"
    assert list(adjacent_bounds(text, {10})) == [
        "if (a <= 9) x = b >= 10;",
        "if (a < 10) x = b > 9;",
        "if (a <= 9) x = b > 9;",
    ]
    assert not list(adjacent_bounds(text, {11}))
    assert not list(adjacent_bounds("if (a < 10.0f || b > 0u) {}"))
    assert len(list(adjacent_bounds("if (a <= 5) x = b <= 5;"))) == 3


def test_simple_setter_requires_complete_argument_sequence():
    stores = [("sh", 5, 4, 8), ("jr", 31), ("sh", 6, 4, 10)]
    assert store_parameters(stores, 2) == "short"
    assert store_parameters(stores, 1) is None
    for bad in [("sh", 7, 4, 10), ("sh", 6, 4, 12), ("sw", 6, 4, 10), ("sh", 6, 3, 10)]:
        assert store_parameters(stores[:2] + [bad], 2) is None
    assert store_parameters([("jr", 31), ("sw", 5, 4, 0)], 1) == "unsigned int"


def test_setter_prototypes():
    src = "void fn2_abcdef(void *, int, int);\nvoid fn_abc(void *, int, ...);"
    stores = [("sh", 5, 4, 8), ("jr", 31), ("sh", 6, 4, 10)]
    assert list(setter_candidates(src, lambda _: stores)) == [
        src.replace("int, int", "short, short")]
    assert not list(setter_candidates(src, lambda _: []))


def test_byte_cursor_requires_dead_saved_pointer():
    src = """struct S_ptr { int m0; };
struct S_value { unsigned char m0; char m1[4]; };
  struct S_ptr *t4;
  struct S_value *t5;
  t5 = (struct S_value *)t4->m0;
  t4->m0 = (int)t5->m1;
  t3 = t5->m0;
"""
    result, = byte_cursor(src)
    assert "unsigned char *m0;" in result and "t3 = *(t4->m0++);" in result
    assert "t5" not in result
    assert not list(byte_cursor(src + "  return t5;"))
    assert not list(byte_cursor(src.replace("unsigned char", "signed char")))


def test_self_offset_and_flags():
    src = "  p = (T *)(((int)a0 + a0->mc) - 8);"
    assert list(byte_offset(src)) == [src.replace("(int)", "(char *)")]
    assert not list(byte_offset(src.replace("a0->", "a1->")))
    test = "  return ((a0->m0 | a0->m4) | a0->m8) != 0;"
    result, = flag_union(test)
    assert result.count("flag_bits |=") == 2
    assert not list(flag_union(test.replace(" | ", " || ")))
