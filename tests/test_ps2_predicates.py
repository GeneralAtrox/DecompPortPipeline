from matching.ps2_predicates import (
    accumulators, float_range, indexed_argument, narrow_tests, predicate_variants,
)


def test_scaled_short_array_and_compound_update():
    src = """int me_X(int a0) {
  int t0;
  int t1;
  while (t1 < 10) {
  t2 = (short)*(short *)((a0 + (t1 * 2)) + 134);
  t0 = t0 + (short)t3->m1a;
  t1 = t1 + 1;
  }
  return t0;
}
"""
    variants = dict(predicate_variants(src))
    assert set(variants) == {"indexed", "indexed-sum", "sum"}
    out = variants["indexed-sum"]
    assert "char pad[134]; short values[10];" in out
    assert "t2 = a0->values[t1];" in out
    assert "t0 += (short)t3->m1a;" in out and "t1 = t1 + 1;" in out
    for bad in [src.replace("134", "135"), src.replace("* 2", "* 4"),
                src.replace("10", "0"), src + "use(a0);", src + "if (t1 < 5) {}"]:
        assert not list(indexed_argument(bad))


def test_byte_layout_across_read_and_write():
    prefix = "int me_X(int a0, int a1) {\n  if (a1 < 6) {\n"
    access = "*(signed char *)((a0 + a1) + 380)"
    for stmt in ("return " + access, access + " = 1"):
        out, = indexed_argument(prefix + stmt + ";\n  }\n}")
        assert "char pad[380]; signed char values[6];" in out
        assert "a0->values[a1]" in out


def test_only_narrow_formals_and_simple_updates():
    src = "void me_X(unsigned char a2, int a1) { if ((a2 == 0) || (a1 != 0)) {} }"
    out, = narrow_tests(src)
    assert "(!a2) || (a1 != 0)" in out
    assert not list(narrow_tests(src.replace("unsigned char", "int")))
    expr = "  t0 = t0 - t1 + t2;"
    assert accumulators(expr) == expr


def test_float_short_circuit_requires_same_fallback():
    src = """int me_X(float f0, float f1, float f2) {
  bool t2;
  t2 = f0 >= f1;
  if (t2) {
  return f0 <= f2;
  }
  return t2;
}"""
    out, = float_range(src)
    assert "return (f0 >= f1) && (f0 <= f2);" in out
    assert not list(float_range(src.replace("return t2;", "return 1;")))
