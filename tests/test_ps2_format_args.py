import pytest

from matching.ps2_format_args import format_arguments


SOURCE = """void fn_abc(...);
  if (p->m4 >= 0) { } else {
  fn_abc(&D1_1122, &D_3344);
  }
"""


def test_missing_argument():
    revised = SOURCE.replace("&D_3344);", "&D_3344, p->m4);")
    lookup = {"D1_1122": b"%% %s %04d"}.get
    assert list(format_arguments(SOURCE * 2, lookup)) == [revised * 2]
    assert not list(format_arguments(revised, lookup))


@pytest.mark.parametrize("fmt", [
    None, b"%s", b"%s %s", b"%s %f", b"%s %lld", b"%s %*d",
    b"%s %d %d", b"%s %d%", b"%s\x01%d", b"%%", b"plain"
])
def test_no_safe_integer_candidate(fmt):
    assert not list(format_arguments(SOURCE, lambda _: fmt))


@pytest.mark.parametrize("src", [
    SOURCE.replace("...", "int"),
    SOURCE.replace("  fn_abc", "  other();\n  fn_abc"),
    SOURCE.replace("p->m4", "get()"),
])
def test_only_adjacent_variadic_calls(src):
    assert not list(format_arguments(src, lambda _: b"%s %d"))
