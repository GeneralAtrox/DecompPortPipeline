"""IEEE binary32 rendering and final EE result register candidates."""
import struct

import pytest

from matching.ps2_literals import float_literal, stored_return


def test_signed_zero():
    assert float_literal(0) == "0.0f"
    assert float_literal(0x80000000) == "-0.0f"


def test_round_trip_exponent_boundaries():
    for sign in (0, 0x80000000):
        for exponent in range(255):
            for fraction in (0, 1, 0x400000, 0x7fffff):
                bits = sign | (exponent << 23) | fraction
                literal = float_literal(bits)
                assert literal.endswith("f")
                assert struct.pack("<f", float(literal[:-1])) == struct.pack("<I", bits)


@pytest.mark.parametrize("bits", [-1, 0x100000000, 0x7f800000, 0xff800000, 0x7fc00001])
def test_refuse_special_encodings(bits):
    with pytest.raises(ValueError):
        float_literal(bits)


TEXT = "void me_X(struct S *a0) {\n  a0->m4 = 1;\n}\n"
CODE = [("addiu", 2, 0, 1), ("sw", 2, 16, 4), ("ld", 31, 29, 16),
        ("lq", 16, 29, 0), ("jr", 31), ("addiu", 29, 29, 32)]


def test_constant_result():
    assert list(stored_return(TEXT, CODE)) == [
        "int me_X(struct S *a0) {\n  a0->m4 = 1;\n  return 1;\n}\n"]


@pytest.mark.parametrize("pos,change", [
    (0, ("addiu", 2, 0, 2)), (1, ("sw", 3, 16, 4)), (1, ("sw", 2, 29, 4)),
    (2, ("ld", 2, 29, 16)), (5, ("addiu", 2, 0, 0)),
])
def test_refuse_other_result_or_stack_store(pos, change):
    code = CODE.copy()
    code[pos] = change
    assert not list(stored_return(TEXT, code))
