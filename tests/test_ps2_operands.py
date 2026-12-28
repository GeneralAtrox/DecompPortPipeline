from matching.ps2_operands import byte_addresses, field_addresses, float_updates


def test_index_stride():
    source = "extern struct Row D2_abcdef[];\n  return D2_abcdef[t2].m18;"
    value, = field_addresses(source)
    assert "(int)sizeof(struct Row) * t2))->m18" in value
    assert not list(field_addresses(source.replace("t2", "idx()")))


def test_byte_pointer_chain():
    source = """struct Node { struct Buf *m10; };
struct Buf { signed char m0[8]; };
extern struct Node *D_aaaa;
  f(D_aaaa->m10->m0[t0]);"""
    value, = byte_addresses(source)
    assert "*(signed char *)(t0 + (unsigned int)D_aaaa->m10->m0)" in value
    assert not list(byte_addresses(source.replace("signed char", "short")))
    assert not list(byte_addresses(source.replace("*m10", "*m14")))


def test_guarded_sum():
    source = """  float t3;
  t3 = *(float *)&l10.m4;
  if (t3 < (-2.0f)) {
  *(float *)&l10.m4 = (t3 + 4.0f);
  }"""
    value, = float_updates(source)
    assert "*(float *)&l10.m4 += 4.0f;" in value
    assert not list(float_updates(source.replace("m4 =", "m8 =")))
    assert not list(float_updates(source.replace("float t3", "int t3")))


def test_scaled_difference():
    decl = "".join(f"  float t{i};\n" for i in range(4))
    source = decl + "  t0 = ((t1 - t2) * t3);"
    value, = float_updates(source)
    assert value.endswith("  t0 = t1 - t2;\n  t0 *= t3;")
    assert not list(float_updates(source.replace("* t3", "* t0")))
    assert not list(float_updates(source.replace("float t2", "int t2")))


def test_masked_offset():
    source = """struct Node { struct Buf *m10; };
struct Buf { signed char m0[8]; };
extern struct Node *D_aaaa;
  D_aaaa->m10 = (struct Buf *)(choose() & 1);
  f(D_aaaa->m10->m0[t0]);"""
    value, = byte_addresses(source)
    assert "unsigned int m10;" in value
    assert "D_aaaa->m10 = (choose() & 1);" in value
    assert "t0 + D_aaaa->m10)" in value
    assert "->m0" not in value
