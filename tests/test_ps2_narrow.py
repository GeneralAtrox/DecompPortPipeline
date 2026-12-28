from matching.ps2_narrow import (
    argument_loads, boolean_locals, boolean_result, call_loads, narrow_locals,
)


def test_call_delay_and_overwrite():
    code = [("lh", 5, 16, 2), ("lbu", 6, 29, 43), ("jal", 96), ("daddu", 5, 2, 0)]
    assert list(call_loads(code)) == [(96, 2, "unsigned char")]
    code[-1] = ("lb", 5, 4, 1)
    assert list(call_loads(code)) == [(96, 1, "signed char"), (96, 2, "unsigned char")]
    assert not list(call_loads(code[:-1]))


def test_prior_call_does_not_supply_arguments():
    code = [("jal", 128), ("lhu", 4, 3, 0), ("jal", 96), ("nop",)]
    assert list(call_loads(code)) == [(128, 0, "unsigned short")]


def test_overlays_and_conflicting_widths():
    src = "void fn2_60(void *, int);\nvoid fn1_60(void *, int);"
    code = [("lb", 5, 16, 3), ("jal", 96), ("nop",)]
    assert list(argument_loads(src, code, 2)) == [src.replace("*, int", "*, signed char", 1)]
    assert not list(argument_loads(src, code + [("jal", 96), ("lh", 5, 4, 4)], 2))
    assert not list(argument_loads(src.replace("void *", "float"), code, 2))


def test_flag_only_accepts_zero_one_and_direct_tests():
    src = "  int t1;\n  t1 = 0;\n  if (t1 == 0) {\n  t1 = 1;\n  }\n"
    flag, = boolean_locals(src)
    assert "bool t1;" in flag and "if (!t1)" in flag and "t1 = true;" in flag
    assert not list(boolean_locals(src + "  use(t1);"))
    assert not list(boolean_locals(src.replace(" = 1;", " = 2;")))
    pair = "int me_X() {\n  int t3;\n" + src + "  t3 = t1;\n  return t3;\n}\n"
    result, = boolean_result(pair)
    assert result.startswith("bool me_X") and "bool t3;" in result
    assert not list(boolean_result(pair.replace("t3 = t1", "t3 = t2")))


def test_local_requires_cast_and_constant():
    src = "  int t3;\n  t3 = (unsigned short)a0;\n  t3 = 43;\n"
    assert list(narrow_locals(src, [("daddiu", 7, 0, 43)])) == [
        src.replace("int t3;", "unsigned short t3;")]
    assert not list(narrow_locals(src, [("daddiu", 7, 1, 43)]))
    assert not list(narrow_locals(src, [("daddiu", 7, 0, 42)]))
