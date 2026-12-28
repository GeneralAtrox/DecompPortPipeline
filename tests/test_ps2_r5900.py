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
