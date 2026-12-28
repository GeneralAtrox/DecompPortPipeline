"""R5900 micro-operation and frame invariants."""
from types import SimpleNamespace as Obj

import pytest

from matching.ps2_r5900 import ACC, extended_set, frame_alias, scalar_pack_operand


def test_pack_lanes_and_zero():
    assert extended_set(("mmi", 9, 14, 7, 8, 9)) == (7, ("pack64", ("r", 8), ("r", 9)))
    assert extended_set(("mmi", 9, 14, 2, 0, 5))[1][1] == ("c", 0)
    assert extended_set(("mmi", 9, 15, 2, 0, 5)) is None


def test_scalar_projection_is_local():
    pack = ("pack64", ("r", 6), ("r", 7))
    assert scalar_pack_operand(("b", "&", pack, ("c", 7))) == ("b", "&", ("r", 7), ("c", 7))
    assert scalar_pack_operand(("b", "por", pack, pack))[2] == pack
    for op in ("d+", "d-"):
        assert scalar_pack_operand(("b", op, pack, pack)) == ("b", op, ("r", 7), ("r", 7))
        effect = ("pack64", ("call", 128), ("r", 7))
        assert scalar_pack_operand(("b", op, effect, pack))[2] == effect


@pytest.mark.parametrize("op,dst,sign", [
    ("madd.s", 34, "f+"), ("msub.s", 34, "f-"),
    ("madda.s", ACC, "f+"), ("msuba.s", ACC, "f-"),
])
def test_accumulator_chain(op, dst, sign):
    assert extended_set(("mula.s", 32, 33)) == (ACC, ("b", "f*", ("r", 32), ("r", 33)))
    decoded = (op, 40, 41) if dst == ACC else (op, dst, 40, 41)
    assert extended_set(decoded) == (dst, ("b", sign, ("r", ACC), ("b", "f*", ("r", 40), ("r", 41))))


def frame():
    def assign(dst, expr):
        return Obj(k="set", dst=dst, ex=expr, val=None)
    sp = ("r", 29)
    return [Obj(term=("ret",), ops=[
        assign(29, ("+i", sp, -32)),
        Obj(k="st", dst=None, ex=(sp, 0), val=("r", 30), T="Q"),
        assign(30, sp),
        assign(4, ("ld", "w", ("r", 30), 20)),
        assign(29, ("r", 30)),
        assign(30, ("ld", "Q", sp, 0)),
        assign(29, ("+i", sp, 32)),
    ])]


def test_fixed_frame():
    blocks = frame()
    assert frame_alias(blocks)
    assert blocks[0].ops[2].ex == ("ld", "w", ("r", 29), 20)
    assert blocks[0].ops[1].val == ("r", 30)


@pytest.mark.parametrize("index", [0, 2, 4, 5, 6])
def test_unproved_frame_not_changed(index):
    blocks = frame()
    blocks[0].ops[index].ex = ("r", 7)
    assert not frame_alias(blocks)
    assert len(blocks[0].ops) == 7


def test_projection_cannot_drop_side_effect():
    expr = ("b", "&", ("pack64", ("call", "helper"), ("r", 7)), ("c", 3))
    assert scalar_pack_operand(expr) == expr


def test_leaf_preservation_intersects_all_targets():
    from matching.ps2_r5900 import leaf_preserves, preserved_mask

    def leaf(reg):
        return leaf_preserves([Obj(term=("ret",), ops=[Obj(k="set", dst=reg)])])

    mask = {2: 1, 7: 6, 9: 8, 44: 16, 33: 32, 32: 64}
    assert preserved_mask([leaf(9), leaf(44)], mask) == 38
    assert preserved_mask([leaf(7), leaf(9)], mask) == 48
    assert preserved_mask([], mask) == 0
    assert preserved_mask([leaf(7), frozenset()], mask) == 0
    for term, ops in [(("ret", "tail"), []), (("go", 0), []),
                      (("ret",), [Obj(k="call")]), (("ret",), [Obj(k="unknown")])]:
        assert not leaf_preserves([Obj(term=term, ops=ops)])


@pytest.mark.parametrize("right,left,reg", [("lwr", "lwl", 2), ("swr", "swl", 5)])
def test_packed_word_delay_slot(right, left, reg):
    from matching.ps2_r5900 import packed_word_leaf

    seq = [(right, reg, 4, 9), ("jr", 31), (left, reg, 4, 12)]
    src = packed_word_leaf(seq)
    assert "#pragma pack(1)" in src and "pad[9]" in src
    assert ("return p->value" in src) == (reg == 2)
    for end in [(left, reg, 4, 11), (left, reg, 5, 12), (left, 8, 4, 12)]:
        assert packed_word_leaf(seq[:2] + [end]) is None
    assert packed_word_leaf([seq[0], ("jr", 25), seq[2]]) is None
    assert packed_word_leaf(seq + [("nop",)]) is None


def test_guarded_lui_uses_only_taken_path():
    from arch.mips_r5900 import Constant, constants, guarded_address

    # bne, lui, unconditional exit, clear, sll, addiu, jr, nop
    words = [0x14800003, 0x3C051234, 0x10000003, 0x00002821,
             0x00043080, 0x24A28008, 0x03E00008, 0]
    pair = Constant(4, 20, 0x12338008, False)
    assert guarded_address(words) == pair
    assert list(constants(words)) == [pair]
    for i, word in [(0, 0x14800004), (1, 0x3C071234), (2, 0x10000002),
                    (3, 0x00003021), (4, 0x00042880), (5, 0x24C28008),
                    (6, 0x1000FFFA), (7, 0x00001021)]:
        bad = words.copy()
        bad[i] = word
        assert guarded_address(bad) is None


def test_wide_mask_and_widening_tail():
    from matching.ps2_r5900 import wide_integer_leaf

    mask = [("dsll32", 2, 4, 9), ("jr", 31), ("dsrl32", 2, 2, 9)]
    assert "0x7fffffULL" in wide_integer_leaf(mask)
    assert wide_integer_leaf(mask[:2] + [("dsrl32", 2, 2, 8)]) is None
    high = [("dsll32", 3, 4, 3), ("lui", 2, 0xF000), ("dsrl32", 3, 3, 3),
            ("jr", 31), ("or", 2, 3, 2)]
    assert "0xfffffffff0000000ULL" in wide_integer_leaf(high)
    assert wide_integer_leaf(high[:-1] + [("or", 2, 4, 2)]) is None
    tail = [("dsll32", 4, 4, 0), ("j", 0x1234), ("dsrl32", 4, 4, 0)]
    assert "fn_1234(unsigned long long)" in wide_integer_leaf(tail)
    assert wide_integer_leaf(tail[:2] + [("dsra32", 4, 5, 0)]) is None


def test_wide_difference_requires_signed_result():
    from matching.ps2_r5900 import wide_integer_leaf

    seq = [("lw", 3, 4, 16), ("lw", 2, 4, 4), ("subu", 2, 3, 2),
           ("dsll32", 2, 2, 0), ("jr", 31), ("dsra32", 2, 2, 0)]
    assert "a[4] - (unsigned int)a[1]" in wide_integer_leaf(seq)
    assert wide_integer_leaf(seq[:-1] + [("dsrl32", 2, 2, 0)]) is None


def test_frame_base_is_a_value_not_a_local():
    from matching.ps2_r5900 import rebase_stack_value

    slot = ("ld", "w", ("spa", 68), 0)
    save = ("st", slot, ("spa", 0))
    anchor = ("frame_base", ("spa", 48))
    assert rebase_stack_value(save, 48, 40, 80) == ("st", slot, anchor)
    index = ("b", "+", ("v", "t1", "i"), ("spa", 0))
    assert rebase_stack_value(index, 48, 40, 80) == (*index[:-1], anchor)


@pytest.mark.parametrize("expr", [
    ("ld", "w", ("spa", 0), 0), ("ld", "Q", ("spa", 72), 0),
    ("ld", "w", ("spa", 48), -12), ("spa", 16), ("spa", 80),
])
def test_saved_frame_bytes_are_not_locals(expr):
    from matching.ps2_r5900 import rebase_stack_value

    with pytest.raises(ValueError):
        rebase_stack_value(expr, 48, 40, 80)


@pytest.mark.parametrize("anchor,end,size", [(32, 40, 80), (80, 40, 80), (48, 40, 79)])
def test_frame_anchor_must_fit(anchor, end, size):
    from matching.ps2_r5900 import rebase_stack_value

    with pytest.raises(ValueError):
        rebase_stack_value(("spa", 0), anchor, end, size)


def test_por_projection_only_at_low_lane_consumer():
    dst, expr = extended_set(("por", 7, 8, 9))
    assert dst == 7 and expr == ("por128", ("r", 8), ("r", 9))
    assert extended_set(("por", 7, 8, 0)) is None
    assert scalar_pack_operand(expr) == expr
    low = ("b", "|", ("r", 8), ("r", 9))
    assert scalar_pack_operand(("pack64", expr, expr)) == ("pack64", low, low)
    assert scalar_pack_operand(("b", "|", expr, ("r", 3)))[2] == low
    assert scalar_pack_operand(("b", "por", expr, expr))[2] == expr


def test_preserve_later_field_in_stack_argument():
    from matching.ps2_r5900 import preserve_stack_fields

    def store(offset):
        return Obj(k="st", ex=(("r", 29), offset), val=("r", 6))

    take = Obj(k="set", dst=5, ex=("+i", ("r", 29), 16))
    overwrite = Obj(k="set", dst=5, ex=("c", 0))
    call = Obj(k="call")
    assert preserve_stack_fields([Obj(ops=[store(16), store(32), take, call])])
    assert not preserve_stack_fields([Obj(ops=[store(16), take, call])])
    assert not preserve_stack_fields([Obj(ops=[store(16), store(32), take, overwrite, call])])
    assert not preserve_stack_fields([Obj(ops=[store(16), store(32), call, take])])
