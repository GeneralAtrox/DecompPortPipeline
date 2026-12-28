from matching.ps2_frame import (
    direct_byte_test, retry_counter, return_switch, scalar_home_boundary, trailing_homes,
)


def test_home_count():
    sig = "int me_X(int a0) {"
    assert list(trailing_homes(sig, 64, 32)) == ["int me_X(int a0, int, int) {"]
    for sizes in [(32, 32), (16, 32), (48, 24), (176, 32)]:
        assert not list(trailing_homes(sig, *sizes))
    assert not list(trailing_homes("int me_X(int a0, ...) {", 64, 32))


def test_byte_call():
    text = "if ((unsigned char)fn2_abc(1) == 0)"
    assert direct_byte_test(text) == "if (!(unsigned char)fn2_abc(1))"
    other = text.replace("==", "!=")
    assert direct_byte_test(other) == other


def test_home_boundary():
    lines = [("addiu", 29, 29, -64), ("sd", 31, 29, 0), ("sw", 5, 29, 48)]
    decl = "struct S_L1c { float m0; char pad4[32]; };"
    assert list(scalar_home_boundary(decl, lines)) == ["struct S_L1c { float m0; };"]
    assert not list(scalar_home_boundary(decl + "\n  call(&l1c);", lines))
    assert not list(scalar_home_boundary(decl, lines[:1] + [("jal", 1)] + lines[1:]))
    assert not list(scalar_home_boundary(decl.replace("[32]", "[36]"), lines))


def test_switch_default_path():
    src = """  int t3;
  t3 = (unsigned char)a1->mc;
  if (t3 == 1) { } else {
  if (t3 != 0) {
  goto L3;
  }
  return 8;
  }
  return 6;
  L3: ;
  return -1;
"""
    assert list(return_switch(src)) == ["""  switch ((unsigned char)a1->mc) {
  case 0:
  return 8;
  case 1:
  return 6;
  }
  return -1;
"""]
    for bad in [src.replace("== 1", "== 2"), src + "  goto L3;\n", src + "  use(t3);"]:
        assert not list(return_switch(bad))


def test_counter_needs_decrement_evidence():
    src = """  int t2;
  for (;;) {
  if (fail()) {
  return -1;
  }
  if (D_ff.m0 == 0) {
  t1 = 64;
  do {
  t2 = t1;
  t1 = t2 - 1;
  } while (t2 != 0);
  }
  }
  return t0;
}
"""
    decoded = [("daddu", 2, 17, 0), ("addiu", 17, 2, -1), ("bne", 2, 0, 16)]
    result, = retry_counter(src, decoded)
    assert "while (t1--)" in result and result.count("break;") == 2
    assert not list(retry_counter(src, decoded[:-1]))
    assert not list(retry_counter(src, [decoded[0], ("addiu", 17, 2, 1), decoded[2]]))
