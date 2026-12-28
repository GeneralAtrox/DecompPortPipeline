from matching.ps2_frame import layout_candidates, parameter_layout

STORES = [("addiu", 29, 29, -48), ("swc1", 44, 29, 16), ("sw", 4, 29, 32)]
HEADER = """struct S_Lc { float m0; char pad4[32]; };
int me_X(int a0, float f0) {
  struct S_Lc lc;
"""


def test_mixed_homes():
    candidate, = parameter_layout(HEADER, STORES)
    assert "me_X(float f0, int a0)" in candidate
    assert "pad4" not in candidate
    escaped, = parameter_layout(HEADER + "  f(&lc);", STORES)
    assert "pad4" in escaped
    assert not list(parameter_layout(candidate, STORES))


def test_invalid_homes():
    for stores in [STORES[:-1], STORES[:2] + [("sw", 4, 29, 28)],
                   STORES[:2] + [("sw", 4, 28, 32)], STORES[:2] + [("swc1", 44, 29, 32)],
                   [STORES[0], ("nop",), *STORES[1:]]]:
        assert not list(parameter_layout(HEADER, stores))
    assert not list(parameter_layout(HEADER.replace("int a0", "int a1"),
                                     STORES[:2] + [("sw", 5, 29, 32)]))


def test_float_call_pair():
    body = """  float t1;
  int t2;
  t1 = fn_abc(a0);
  lc.m0 = __sqrt(((t1 + fn_def(a0)) / f0), 0.0f);
  t2 = (int)lc.m0 + 1;
  return t2;
}
"""
    def paired(t):
        return any("fn_abc(a0) + fn_def" in x and "++t2" in x and "t1" not in x
                   for x in layout_candidates(HEADER + t, STORES))

    assert paired(body)
    assert not paired(body.replace("return t2", "return t2 + (int)t1"))


def test_guard_return():
    body = """  if (a0 == 0) {
  if ((unsigned char)D_abc[a0].m0 != 0) {
  return 0;
  }
  }
  return 1;
  return 0;
}
"""
    assert any("if (a0 || ((unsigned char)D_abc[a0].m0 == 0))" in y
               for y in layout_candidates(HEADER + body, STORES))


def test_switch_temp():
    body = """  int t1;
  if (a0) {
  t1 = (unsigned char)D_abc[a0].m0;
  if (t1 != 4) {
  if ((t1 != 3) && (t1 != 2)) {
  } else {
  a0 = 1;
  }
  }
  }
  if ((a0 == 0) && ((unsigned char)D_abc[a0].m0 != 3)) { } else {
  return 1;
  }
  return 0;
}
"""
    def switched(t):
        return any("case 2: case 3:" in y and "t1" not in y
                   for y in layout_candidates(HEADER + t, STORES))

    assert switched(body)
    assert not switched(body.replace("return 0", "return t1"))
