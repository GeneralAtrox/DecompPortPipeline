from matching.ps2_control import (
    cursor_walk, exit_chains, explicit_exits, narrow_forward, paired_calls,
)


def test_shared_exit_chains():
    seq = [("beq", 5, 0, 116), ("nop",), ("bne", 4, 3, 116), ("nop",),
           ("beq", 0, 0, 128), ("nop",)]
    assert exit_chains(seq, 100) == {4}
    assert not exit_chains(seq, 101)
    assert not exit_chains(seq[:4], 100)
    assert not exit_chains(seq[:4] + [("beq", 1, 0, 128)], 100)


def test_explicit_returns_are_candidates_only_for_void():
    text = """void me_X(int a0) {
  if (a0) {
  call();
  } else {
  other();
  }
}
"""
    result, = explicit_exits(text, 1)
    assert "call();\n  return;\n  } else {" in result
    assert not list(explicit_exits(text, 0))
    assert not list(explicit_exits(text.replace("void", "int"), 1))


def test_walk_requires_one_link_field():
    src = """  t3 = (struct S_next *)t2->m4;
  if (t3 != 0) {
  do {
  t4 = (struct S_node *)t3;
  t3 = (struct S_next *)t3->m4;
  } while (t3 != 0);
  } else {
  t4 = (struct S_node *)t2;
  }
  t4->m4 = (int)a0;
"""
    result, = cursor_walk(src)
    assert result.startswith("  t4 = (struct S_node *)t2;\n  while (")
    assert "t4->m4 = (int)a0;" in result
    assert not list(cursor_walk(src.replace("t3->m4", "t3->m8")))


def test_width_and_call_arity():
    src = "int fn1_abc(int);\nint me_X(signed char a0) {\n  return fn1_abc(a0);\n}\n"
    assert list(narrow_forward(src)) == [src.replace("(int);", "(signed char);")]
    assert not list(narrow_forward(src.replace("signed char", "unsigned char")))
    assert not list(narrow_forward(src.replace("(a0);", "(a0, 1);")))


def test_paired_call_result():
    src = """int me_X(int a0) {
  if (a0) {
  if (a0 > 1) {
  return fn_123(a0);
  }
  a0 = 2;
  return fn_123(a0);
  }
  return t1;
}
"""
    result, = paired_calls(src)
    assert result.startswith("void me_X") and result.count("fn_123(a0);") == 2
    assert not list(paired_calls(src.replace("fn_123", "fn_456", 1)))
