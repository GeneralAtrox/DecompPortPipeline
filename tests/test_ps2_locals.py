from matching.ps2_locals import (
    adjacent_fields, argument_copy, bounded_locals, byte_tests, global_cursor, indexed_predecessor,
)


def test_aligned_local_and_internal_pad():
    code = "struct S_L20 { long long m0; char pad8[8]; long long m10; char pad18[4]; };"
    assert next(bounded_locals(code)) == code.replace(" char pad18[4];", "")
    assert not list(bounded_locals(code + "\n  use(&l20, 28);"))


def test_bound_from_calls():
    code = "struct S_L60 { int m0; char pad4[24]; };\n  f(&l60, 12);\n  g(&l60, 16);"
    assert "pad4[12]" in next(bounded_locals(code))
    assert not list(bounded_locals(code.replace("16", "48")))


def test_pair_adjacent_fields():
    code = """struct S_L20 { char pad0[2]; unsigned short m2; };
struct S_L24 { int m0; char pad4[8]; };
  struct S_L24 l24;
  f(&l20, &l24.m0, &l24);
"""
    assert "f(&l20, &l20.m4, &l20.m4)" in next(adjacent_fields(code))
    assert not list(adjacent_fields(code + "  g(l24);"))


def test_predecessor_needs_matching_storage():
    code = """struct S_L1c { int m0[1]; };
struct S_L20 { char pad0[16]; };
  struct S_L1c l1c;
  f(&l20);
  return l1c.m0[t3];
"""
    result = next(indexed_predecessor(code))
    assert "int m0[4]" in result and "l20.m0[t3-1]" in result
    assert not list(indexed_predecessor(code.replace("16", "15")))
    assert not list(indexed_predecessor(code + "  g(&l1c);"))


def test_argument_copy_reload():
    code = "void me_X(struct S *a0) {\n  a0 = f(a0);\n}"
    ins = [("sw", 4, 29, 32), ("lw", 16, 29, 32)]
    assert "struct S *a0 = incoming;" in next(argument_copy(code, ins))
    assert not list(argument_copy(code, ins[:1] + [("lw", 16, 29, 48)]))


def test_byte_condition_keeps_boolean_value_in_assignment():
    src = "  t0 = (a0 != 0);\n  if ((a0 != 0) && (a1 == 0)) {"
    assert byte_tests(src) == "  t0 = (a0 != 0);\n  if ((a0) && (!a1)) {"


def test_cursor_requires_register_pair_and_valid_stride():
    code = """struct S_t1 { unsigned char m0; };
  int t0;
  int t3;
  t0 = 1048576;
  t1 = (struct S_t1 *)(t0 + 32);
  t3 = (int)t1;
  t1 = (struct S_t1 *)(t3 + 12);
"""
    ins = [("lui", 16, 16), ("addiu", 16, 16, 32)]
    result = next(global_cursor(code, ins))
    assert "D_100020[]" in result and "gap[11]" in result
    assert "t1 = t3 + 1;" in result and "sizeof(struct S_t1) == 12" in result
    assert not list(global_cursor(code, ins[:1]))
    assert not list(global_cursor(code.replace("+ 12", "+ 11"), ins))
