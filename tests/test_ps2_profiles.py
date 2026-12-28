from matching.ps2_arguments import compared_results, indexed_call_base
from matching.ps2_profiles import (
    callback_candidates, callback_cursor, format_flags, optimization_profiles, parse_flags,
)


def test_profiles_roundtrip():
    flags = ("-O3,p", "-Cpp_exceptions", "off", "-sdatathreshold", "0")
    options = set(optimization_profiles(flags))
    assert len(options) == 22
    assert (*flags, "-pragma", "opt_strength_reduction off") in options
    assert parse_flags("-O3,p -Cpp_exceptions off") == flags[:3]
    for args in options:
        assert args[1:5] == flags[1:]
        assert parse_flags(format_flags(args)) == args


CALL = """struct S_r { char pad0[16]; int m10[4]; };
int fn_abc(void *);
void me_X(int a0) {
  int t0;
  struct S_t1 *t1;
  t0 = ((struct S_r *)fn_def())->m10[a0];
  if (fn_abc(t1) != (int)fn_123) {
  return;
  }
}
"""


def test_call_evaluation():
    result, = compared_results(CALL)
    assert "int call_result0 = fn_abc(t1);" in result
    assert "if (call_result0 != (int)fn_123)" in result
    assert not list(compared_results(result))
    assert not list(compared_results(CALL.replace("int fn_abc", "float fn_abc")))
    assert not list(compared_results(CALL.replace("if (", "if (a0 && ")))
    variants = list(callback_candidates(CALL))
    assert result in variants
    assert any("a0 * 4u + (unsigned int)fn_def()" in v for v in variants)
    assert any("*t1;\n  int t0;" in v for v in variants)


def test_index_width():
    assert not list(indexed_call_base(CALL.replace("int m10", "short m10")))
    assert not list(indexed_call_base(CALL.replace("int a0", "float a0")))
    assert not list(indexed_call_base(CALL.replace("[a0]", "[a0++]")))


CURSOR = """struct S_rec { int m0; int m4; };
extern struct S_rec D_abc[];
void me_X() {
  int t0;
  int t1;
  t0 = 0;
  while (t0 < D_def.m0) {
  t1 = D_abc[t0].m0;
  if ((int)fn_123 != t1) {
  ((void (*)(int))t1)(D_abc[t0].m4);
  }
  t0 = t0 + 1;
  }
}
"""


def test_cursor_recovery():
    variant, = callback_cursor(CURSOR)
    assert variant.count("cursor->") == 2
    assert "  }\n  ++cursor;\n  t0 = t0 + 1;" in variant
    assert not list(callback_cursor(CURSOR.replace("int m4;", "int m4; int m8;")))
    assert not list(callback_cursor(CURSOR.replace("D_abc[t0].m4", "D_abc[t1].m4")))
    assert not list(callback_cursor(CURSOR.replace(" + 1;", " + 2;")))
