"""Synthetic lifted loops and R5900 instruction fragments."""
import pytest

from matching.ps2_loops import all_pass, first_free, indexed_loops, unrolled_loop


SOURCE = """void me_X(struct X *a0) {
  int t0;
  t0 = 0;
  do {
  consume(a0->m4);
  t0 = t0 + 1;
  a0->m4 = 0;
  a0 = (struct X *)a0->m10;
  } while (t0 < 17);
}
"""


def test_indexed_store():
    local, direct = indexed_loops(SOURCE)
    assert "t0 * 16" in local and "t0 < 17" in local
    assert "consume(indexed_item->m4)" in local and "indexed_item->m4 = 0" in local
    assert "indexed_item" not in direct and direct.count("t0 * 16") == 2


@pytest.mark.parametrize("old,new", [
    ("m10", "m0"), ("< 17", "< 0"), ("m4 = 0", "m4 = t0"),
    ("consume(a0->m4)", "a0 = 0"), ("17);", "17);\n  use(a0);"),
])
def test_no_unsafe_indexing(old, new):
    assert not list(indexed_loops(SOURCE.replace(old, new)))


def test_all_pass_pointer_variant():
    src = """bool fn_123(int, int);
int me_X(int a0) {
  int t0, t2;
  t0 = 2;
  do {
  if (!fn_123(t0, (a0 + 16))) {
  return 0;
  }
  t0 = t0 + 1;
  t2 = 1;
  } while (t0 < 7);
  return t2;
}
"""
    original, pointer = all_pass(src)
    assert "return 1;" in original and "fn_123(int, char *)" in pointer
    assert "me_X(char *a0)" in pointer
    assert not list(all_pass(src.replace("< 7", "< 2")))


def test_fold_halfword_sum():
    seq = [("lh", i+5, 4, 32+2*i) for i in range(8)]
    seq += [("addu", 2, 2, i+5) for i in range(8)]
    seq += [("addiu", 3, 3, 8), ("slti", 1, 3, 24), ("bne", 1, 0, 0),
            ("addiu", 4, 4, 16), ("jr", 31), ("nop",)]
    assert "src[16+i]" in unrolled_loop(seq)
    seq[0] = ("lh", 5, 4, 30)
    assert unrolled_loop(seq) is None


def test_fold_copy_preserves_padding_limit():
    seq = [("addiu", 3, 3, 8)]
    for i in range(8):
        seq.extend([("lw", 8, 10, 4*i), ("sw", 8, 9, 16+4*i)])
    seq += [("lw", 7, 9, 0), ("sw", 7, 8, 16), ("addiu", 3, 3, 1),
            ("slti", 1, 3, 7), ("sw", 0, 5, 16), ("slti", 4, 3, 7), ("jr", 31), ("nop",)]
    source = unrolled_loop(seq)
    assert "dst[4+i] = src[i]" in source and "i < 7" in source
    seq[-4] = ("sw", 2, 5, 16)
    assert unrolled_loop(seq) is None


def test_first_free_layout():
    seq = [("daddu", 5, 0, 0), ("nop",), ("lw", 3, 4, 16), ("andi", 3, 3, 1),
           ("bne", 3, 0, 32), ("addiu", 2, 4, 16), ("beq", 0, 0, 56), ("nop",),
           ("addiu", 5, 5, 1), ("slti", 2, 5, 7), ("bne", 2, 0, 8), ("addiu", 4, 4, 24),
           ("daddu", 2, 0, 0), ("nop",), ("jr", 31), ("nop",)]
    source = first_free(seq)
    assert "tail[20]" in source and "slots[7]" in source
    seq[5] = ("addiu", 2, 4, 12)
    assert first_free(seq) is None
