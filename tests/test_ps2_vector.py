"""Independent synthetic VU0 instruction fixtures, including delay slots."""
import pytest

from matching.ps2_vector import UnsupportedVector, VectorLeaf, lane_ops


@pytest.mark.parametrize("word, expected", [
    (0x4BE521AB, (6, 15, 4, 5, "max", None)),
    (0x4BE521EF, (7, 15, 4, 5, "min", None)),
    (0x4BC5216A, (5, 14, 4, 5, "*", None)),
    (0x4B052941, (5, 8, 5, 5, "+", 1)),
    (0x4BE72A59, (9, 15, 5, 7, "*", 1)),
    (0x4BE7329A, (10, 15, 6, 7, "*", 2)),
])
def test_lanes(word, expected):
    assert lane_ops(word) == expected


def test_broadcast_reads_previous_value_before_overwrite():
    state = VectorLeaf()
    state.vectors[4] = list("abcd")
    state.vectors[5] = list("wxyz")
    state.cop2(0x4BE52158)  # vmulx.xyzw vf5,vf4,vf5x
    assert state.lines[-1] == "  float v3 = d * w;"
    state.cop2(0x4B052941)
    assert state.vectors[5] == ["v4", "v1", "v2", "v3"]


def test_delay_store_and_aliasing():
    src = VectorLeaf().emit([("lqc2", 4, 4, 0), ("jr", 31), ("sqc2", 4, 4, 16)])
    assert src.index("v3 = a0[3]") < src.index("a0[4] = v0")
    assert "a0[7] = v3;" in src


def test_q_result_requires_wait():
    state = VectorLeaf()
    state.vectors[5] = list("abcd")
    state.cop2(0x4A0503BD)
    with pytest.raises(UnsupportedVector):
        state.cop2(0x4B000160)
    state.cop2(0x4A0003BF)
    state.cop2(0x4B000160)
    assert state.lane(5, 0) == "v1"
    state.cop2(0x4A0503BD)
    with pytest.raises(UnsupportedVector):
        state.cop2(0x4B000160)


def test_unknown_lanes_and_control_flow_are_refused():
    with pytest.raises(UnsupportedVector):
        VectorLeaf().emit([("jr", 31), ("sqc2", 4, 4, 0)])
    with pytest.raises(UnsupportedVector):
        VectorLeaf().emit([("lqc2", 4, 5, 0), ("jr", 31)])
    with pytest.raises(UnsupportedVector):
        VectorLeaf().emit([("lqc2", 4, 5, 0), ("jal", 128), ("jr", 31), ("nop",)])


def test_q_component_selectors_and_wait():
    state = VectorLeaf()
    state.vectors[5] = list("abcd")
    state.cop2(0x4B0503BD)
    assert state.lines == ["  float v0 = __sqrt(c, 0.0f);"]
    state.cop2(0x4A0002FF)
    with pytest.raises(UnsupportedVector):
        state.cop2(0x4BE0299C)
    state.cop2(0x4A0003BF)
    state.cop2(0x4A6503BC)
    assert state.lines[-1] == "  float v1 = 1.0f / a;"
    state.cop2(0x4A0003BF)
    state.cop2(0x4BE0299C)
    assert state.lines[-1] == "  float v5 = d * v1;"


def test_cross_product_preserves_w():
    state = VectorLeaf()
    state.vectors.update({10: list("abcd"), 9: list("efgh"), 11: list("ijkl")})
    with pytest.raises(UnsupportedVector):
        state.cop2(0x4BCA4AEE)
    state.cop2(0x4BC952FE)
    state.cop2(0x4BCA4AEE)
    assert state.lines == [
        "  float v0 = b * g;", "  float v1 = c * e;", "  float v2 = a * f;",
        "  float v3 = v0 - f * c;", "  float v4 = v1 - g * a;", "  float v5 = v2 - e * b;",
    ]
    assert state.vectors[11] == ["v3", "v4", "v5", "l"]


def test_scalar_slot_through_stack_alias():
    start = [("addiu", 29, 29, -16), ("addiu", 3, 29, 0), ("lqc2", 5, 4, 0)]
    end = [("lqc2", 4, 3, 0), ("cop2", 0x48222000), ("mtc1", 2, 32),
           ("jr", 31), ("addiu", 29, 29, 16)]
    assert "return f0;" in VectorLeaf().emit(start + [("swc1", 44, 29, 0)] + end)
    for gap in [[], [("swc1", 44, 29, 16)], [("swc1", 44, 29, 0),
                ("addiu", 29, 29, 16), *start], [("addiu", 29, 4, 0)]]:
        with pytest.raises(UnsupportedVector):
            VectorLeaf().emit(start + gap + end)


def test_constant_float_return_with_vector_store():
    body = [("lui", 3, 0xbf80), ("mtc1", 3, 32), ("lqc2", 4, 4, 0),
            ("jr", 31), ("sqc2", 4, 4, 16)]
    assert "return -1.0f;" in VectorLeaf().emit(body)
    with pytest.raises(UnsupportedVector):
        VectorLeaf().emit([("lui", 3, 0x7f80), *body[1:]])
