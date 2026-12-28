"""Candidate scheduling and direct address simplification."""
import pytest

from matching.ps2_builds import conditional_values, direct_loads, union_loads


BRANCH = """int fn_1200();
int me_X(int a0) {
  int t0;
  int t1;
  int t2;
  if (a0 != 0) {
  t0 = fn_1200();
  t1 = t0 * 15;
  } else {
  t2 = fn_1200();
  t1 = t2 * 5;
  }
  return t1;
}
"""


def test_conditional_leaves_one_call_per_arm():
    result, = conditional_values(BRANCH)
    assert "t1 = (a0 != 0) ? fn_1200() * 15 : fn_1200() * 5;" in result
    assert "t0" not in result and "t2" not in result
    assert "int t1;" in result


@pytest.mark.parametrize("src", [
    BRANCH.replace("int fn_", "float fn_"),
    BRANCH.replace("return t1;", "return t0;"),
    BRANCH.replace("t1 = t2", "t0 = t2"),
    BRANCH.replace("int t2;", "short t2;"),
    BRANCH.replace("t2 = fn_1200();", "t2 = fn_1200(t0);"),
])
def test_skip_nonlocal_or_narrow_values(src):
    assert not list(conditional_values(src))


def test_direct_load_keeps_address_and_width():
    src = "extern short D_1234;\nint me_X() { return *(int *)(int)&D_1234; }"
    assert list(direct_loads(src)) == [src.replace("(int)&", "&")]
    assert not list(direct_loads(src.splitlines()[1]))
    assert not list(direct_loads(src.replace("&D_1234;", "&D_1234[3];")))


def test_mixed_width_reads_require_two_known_uses():
    src = "extern short D_1234;\n  t0 = D_1234;\n  f(*(int *)(int)&D_1234);"
    result, = union_loads(src)
    assert "extern U_D_1234 D_1234;" in result
    assert "t0 = D_1234.h;" in result and "f(D_1234.i);" in result
    assert not list(union_loads(src + "\n  D_1234 = 0;"))
    assert not list(union_loads(src.replace("D_1234);", "D_1234[1]);")))
