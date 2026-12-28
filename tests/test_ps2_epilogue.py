from matching.ps2_epilogue import frame_candidates, stack_reloads


def test_recursive_stack_byte():
    text = """int me_X(int a0) {
  struct S_L3c l3c;
  l3c.m0 = 0;
  use(l3c.m0);
  if (a0) {
  return me_X(a0 - 1);
  }
  return a0;
}
"""
    seq = [("sb", 0, 29, 60), ("lb", 6, 29, 60)]
    src = dict(frame_candidates(text, seq))["reload_discard"]
    assert "volatile struct S_L3c l3c;" in src and "void me_X" in src
    assert "  me_X(a0 - 1);" in src and "return" not in src
    assert not list(stack_reloads(text, seq[::-1]))
    assert not list(stack_reloads(text, [seq[0], ("lh", 6, 29, 60)]))
    assert not list(stack_reloads(text.replace("use(l3c.m0)", "use(&l3c)"), seq))


def test_saved_result():
    text = """void me_X() {
  int t0;
  int t1;
  t0 = call();
  if (t0) {
  t1 = 0;
  } else {
  t1 = -1;
  }
}
"""
    assert not list(frame_candidates(text, [("daddu", 3, 17, 0)]))
    src = dict(frame_candidates(text, [("daddu", 2, 17, 0)]))["saved_return"]
    assert src.startswith("int me_X() {\n  int t1;") and src.endswith("  return t1;\n}\n")


def test_narrow_equality():
    text = """int fn_a12(int);
bool me_X(struct S_a0 *a0) {
  int t3;
  t3 = (unsigned short)fn_a12(7);
  return (unsigned short)t3 == (unsigned short)a0->m26a;
}
"""
    src = dict(frame_candidates(text, []))["narrow_check"]
    assert "unsigned short fn_a12(int);" in src and "unsigned short t3;" in src
    assert "if (t3 != a0->m26a)" in src
    assert not list(frame_candidates(text.replace("fn_a12(7)", "other(7)"), []))


def test_loop_carried_copy():
    text = """void me_X() {
  struct S_t3 *t3;
  while (t3) {
  t3 = (struct S_t3 *)t3->m8;
  }
}
"""
    seq = [("daddu", 19, 16, 0), ("nop",), ("bne", 0, 16, 120)]
    src = dict(frame_candidates(text, seq))["loop_copy"]
    assert "  nextItem = t3;\n  }" in src
    assert not list(frame_candidates(text, seq[:2]))


def test_switch_default_shares_int_result():
    src = """int me_X(int a0) {
  int t2;
  switch (a0) {
  case 1:
  t2 = 0;
  break;
  default:
  log_error(a0);
  return 1;
  }
  return t2;
}
"""
    def candidates(text):
        return [t for label, t in frame_candidates(text, []) if label == "default_result"]

    assert candidates(src) == [src.replace("return 1;", "t2 = 1;")]
    call = src.replace("return 1;", "return fn_1234(a0);")
    assert candidates(call) == [call.replace("return fn_", "t2 = fn_")]
    assert not candidates(src.replace("int t2;", "short t2;"))
    assert not candidates(src.replace("default:", "case 2:"))
    assert not candidates(src.replace("return t2;", "notify();\n  return t2;"))
    assert not candidates(src.replace("return 1;", "if (a0) {\n  return 1;\n  }"))
