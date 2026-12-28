"""Tests for combined CodeWarrior source forms."""
import pytest

from matching.ps2_combine import composed_candidates, returned_flag, staged_addresses


FLAG = """int me_X(int a0) {
  int t2;
  t2 = 0;
  if (a0) {
  t2 = 1;
  }
  return t2;
}
"""


def test_boolean_return_and_local_change_together():
    assert list(returned_flag(FLAG)) == [
        FLAG.replace("int me_X", "bool me_X").replace("int t2;", "bool t2;")]


@pytest.mark.parametrize("change", ["t2 = 3;", "t2 = 0;", "return 3;", "f(&t2);", "++t2;"])
def test_refuse_non_boolean_use(change):
    assert not list(returned_flag(FLAG.replace("t2 = 1;", change)))


def test_materialize_base_after_scale():
    src = """void me_X() {
  t2 = (struct S_t2 *)((int)&D1_1234[t0] + (t1 * 4));
}
"""
    candidates = dict(composed_candidates(src))
    assert candidates["original-scale_base"] == """void me_X() {
  int eeScale1 = (t1 * 4);
  int eeBase1 = (int)&D1_1234[t0];
  t2 = (struct S_t2 *)(eeBase1 + eeScale1);
}
"""


def test_refuse_mismatched_scale_or_branch():
    src = """  int eeScale2 = (t1 * 4);
  t2 = (struct S_t2 *)((int)&D1_1234[t0] + eeScale3);
"""
    assert not list(staged_addresses(src))
    assert not list(staged_addresses("  goto L2;\n" + src.replace("eeScale3", "eeScale2")))
