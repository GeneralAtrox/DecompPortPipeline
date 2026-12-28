from matching.ps2_varargs import variadic_count, variadic_source, wrapper_variants


def saves(frame, named):
    return [("sd", r, 29, frame - 8*(12-r)) for r in range(4+named, 12)]


def test_empty_variadic():
    start = [("addiu", 29, 29, -80)] + saves(80, 1)
    end = ("addiu", 29, 29, 80)
    ret = ("jr", 31)
    for tail in [[ret, end], [end, ret, ("nop",)]]:
        assert variadic_source("", start + tail) == "void me_X(int a0, ...) {}\n"
    assert not variadic_source("", start + [ret, ("nop",)])
    assert not variadic_count(start[:-1])
    assert not variadic_count(start[:3] + [("jal", 0)] + start[3:])
    assert not variadic_count(start[:-1] + [("sd", 11, 29, 64)])


def test_argument_cursor():
    trace = [("addiu", 29, 29, -160), ("sw", 5, 29, 96)] + saves(160, 2)
    src = """struct S_La0 { int m0; };
struct S_L10 { char pad0[96]; long long m60; };
void me_X(int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7) {
  struct S_L10 l10;
  struct S_La0 la0;
  int t2;
  int t3;
  l10.m60 = a2;
  if (2 >= 8) {
  t2 = 0;
  } else {
  t3 = 8;
  t3 = t3 - 2;
  t2 = t3 * 8;
  }
  send(&l10, a1, ((int)&la0 - t2));
}
"""
    result = variadic_source(src, trace)
    assert "char l10[64]" in result and "int a1, ..." in result
    assert "__builtin_args_info(2)" in result and "__builtin_next_arg(a1)" in result
    assert "S_L" not in result and "t2" not in result
    assert not variadic_source(src.replace("m60", "m58"), trace)
    assert not variadic_source(src.replace("2 >= 8", "3 >= 8"), trace)


def test_call_forwarding():
    text = "  int t2;\n  t2 = fn_get();\n  fn_out(a0, t2);\n"
    assert list(wrapper_variants(text)) == [text, "  fn_out(a0, fn_get());\n"]
    extra = text + "  use(t2);\n"
    assert list(wrapper_variants(extra)) == [extra]
