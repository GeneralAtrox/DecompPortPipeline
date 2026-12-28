"""Synthetic EE argument lifetimes and typed address calculations."""
from matching.ps2_access import (
    byte_offsets, contiguous_words, copy_profiles, paired_indices, pointer_comparisons, saved_parameters,
)


PAIR = """struct S_word { char pad0[4]; };
struct S_a0 { struct S_word m0[3]; int mc[4]; };
void fn_abc(void *, int);
void me_X(struct S_a0 *a0) {
  struct S_t4 *t4;
  int t5;
  t4 = (struct S_t4 *)&a0->m0[fn_123(a0)];
  t5 = fn_123(a0);
  fn_abc(t4->mc, t5);
}
"""


def test_pair_preserves_both_calls():
    src, = paired_indices(PAIR)
    assert "fn_abc((void *)a0->mc[fn_123(a0)], fn_123(a0));" in src
    assert src.count("fn_123(") == 2 and "t5" not in src
    for old, new in [("pad0[4]", "pad0[8]"), ("t5 = fn_123", "t5 = fn_456"),
                     ("int mc[4]", "short mc[4]"), ("int t5;", "int t5; use(t5);")]:
        assert not list(paired_indices(PAIR.replace(old, new)))


def test_compare_pointer_result_only_for_single_use():
    text = """int fn2_10(void *);
void me_X(struct S_a0 *a0) {
  if (fn2_10((void *)fn_20()) != (int)a0) return;
}
"""
    src, = pointer_comparisons(text)
    assert "void * fn2_10(" in src and "!= a0" in src
    assert not list(pointer_comparisons(text + "fn2_10(0);"))


def test_merge_word_layout():
    text = """struct S_a0 { struct { unsigned char e; char p[3]; } m0[1]; int m4; int m8; int mc; };
int me_X(struct S_a0 *a0) {
  use(a0->m8);
  return *(int *)(((a0->m10 * 4) + (int)a0) + 0);
}
"""
    src, = contiguous_words(text)
    assert "int m0[4];" in src and "use(a0->m0[2])" in src
    assert "return a0->m0[a0->m10];" in src
    assert not list(contiguous_words(text.replace("m10", "m8")))
    assert not list(contiguous_words(text.replace("int m4", "short m4")))


def test_byte_cursor_boolean():
    text = """int me_X() {
  int t1;
  t1 = 0;
  t2 = (fn_123(t0) + t4);
  t1 = 1;
  t4 = t4 + 12;
  return t1;
}
"""
    assert len(list(byte_offsets(text, []))) == 1
    src = list(byte_offsets(text, [("daddiu", 17, 0, 1)]))
    assert len(src) == 3 and "bool t1;" in src[-1]
    assert all("((char *)fn_123(t0) + t4)" in x for x in src)


def test_incoming_register_tests():
    text = """void me_X(int a0, struct S_a1 *a1) {
  if (a0 != 0) {
  if (a1 != 0) {
  goto L3;
  }
  }
  return;
  L3: ;
  fn_abc(a1, a0);
}
"""
    seq = [("daddu", 17, 4, 0), ("beq", 4, 0, 12), ("daddu", 16, 5, 0)]
    flags = ("-O1,p", "-Cpp_exceptions", "off")
    results = list(copy_profiles(text, seq, flags))
    assert any("if (!a0 || !a1)" in x and "fn_abc(savedArg1, savedArg0)" in x for _, _, x in results)
    assert all(f == ("-O3,p", *flags[1:], "-pragma", "opt_propagation off") for _, f, _ in results)
    assert len({x for _, _, x in results}) == len(results)
    assert not list(saved_parameters(text, [("jal", 123), *seq]))
    assert not list(saved_parameters(text.replace("fn_abc(a1, a0)", "fn_abc(&a1, &a0)"), seq))
