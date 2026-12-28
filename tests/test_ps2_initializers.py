from matching.ps2_initializers import aggregate_initializers, count_check, shared_float_zero


def test_indexed_initializer():
    src = """struct S_L20 { u128 m0; u128 m10; };
extern struct { u128 m0; u128 m10; char tail[64]; } D1_abcd;
void me_X() {
  struct S_L20 l20;
  u128 t0;
  int t1;
  t0 = D1_abcd.m10;
  l20.m0 = D1_abcd.m0;
  l20.m10 = t0;
  t1 = 0;
  use((void *)((t1 * 16) + (int)&l20));
}
"""
    value, = aggregate_initializers(src)
    assert "struct S_L20 l20 = D1_abcd;" in value
    assert "u128 items[2]" in value and "use(&l20.items[t1])" in value
    assert "t0" not in value
    for bad in [src.replace("m10", "m20"), src + "use(t0);", src + "use(l20.m0);",
                src.replace("D1_abcd.m10", "D1_abcd.m0")]:
        assert not list(aggregate_initializers(bad))
    alias = src.replace("  u128 t0;", "  struct S_t2 *t2;\n  u128 t0;")
    alias = alias.replace("D1_abcd.", "t2->").replace("  t0 =", "  t2 = (struct S_t2 *)&D1_abcd;\n  t0 =")
    assert list(aggregate_initializers(alias)) == [value]


def test_count_limit():
    ops = ([("nop",)] * 7 + [("daddu", 19, 0, 0), ("daddu", 18, 0, 0),
           ("jal", 16), ("slt", 2, 0, 16), ("andi", 17, 2, 255),
           ("andi", 2, 17, 255), ("slt", 1, 16, 2)] + [("nop",)] * 24)
    src = """struct S_L50 { signed char m0; char pad1[111]; };
int me_X(int a0, void *a1) {
  struct S_L50 l50;
  int t1;
  t1 = fn_ab(a1, &l50, 66);
}
"""
    result, = count_check(src, ops)
    assert "pad1[65]" in result and "unsigned char limit;" in result
    assert "if (0 >= n) return n;" in result
    assert not list(count_check(src, ops + [("jal", 24)]))
    assert not list(count_check(src, ops[1:]))


def test_shared_zero_in_store_order():
    ops = [("swc1", 32, 29, 36), ("swc1", 32, 29, 32)]
    src = "  *(float *)((char *)&l20 + 4) = 0.0f;\n  *(float *)&l20 = 0.0f;\n"
    result, = shared_float_zero(src, ops)
    assert result == "  *(float *)&l20 = *(float *)((char *)&l20 + 4) = 0.0f;\n"
    assert not list(shared_float_zero(src, ops[:1]))
    assert not list(shared_float_zero("  a0->m8 = 0.0f;\n" * 2, ops))
