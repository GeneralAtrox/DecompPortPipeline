"""Synthetic sentinel traversal, iterator and recursive cleanup fixtures."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_tree import clear_tree, erase_range, extreme, tree_operation


def decode(code):
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    return list(decoder.disasm(bytes.fromhex(code), 0))


@pytest.mark.parametrize("side,load", [("left", "8b08"), ("right", "8b4808")])
def test_extreme(side, load):
    end = 11 if side == "right" else 10
    code = f"8b442404 {load} 80792000 75{end+2:02x} 8d09 89c8 {load} 80792000 74{256-end:02x} c3"
    seq = decode(code)
    assert tree_operation(seq) == (side, *extreme(32, side))
    assert tree_operation(decode(code.replace("7920", "7924", 1))) is None
    assert tree_operation(seq[:-1]) is None


def test_range_erase():
    source, targets = erase_range(33, 128, 256)
    assert set(targets.values()) == {128, 256}
    assert "erase(first++)" in source
    assert source.index("clear(head->parent)") < source.index("count=0")


def test_recursive_cleanup_order():
    source, targets = clear_tree(32, 256, 512, [(16, 768), (12, 768)])
    assert set(targets.values()) == {256, 512, 768}
    order = ["run(next->right)", "next=next->left", "field1->drop()", "field0->drop()", "release(p)"]
    assert [source.index(s) for s in order] == sorted(source.index(s) for s in order)


@pytest.mark.parametrize("drops", [[(16, 1), (12, 2)], [(36, 3)], [(13, 4)]])
def test_invalid_drop(drops):
    with pytest.raises(ValueError):
        clear_tree(32, 1, 2, drops)


def test_nested_text_requires_same_release():
    prefix = "53 55 56 8b742410 33db 385e31 57 8be9 8bfe 7500 e8e8ffffff 837e2410 "
    code = prefix + "e810000000 e80b000000 c20400"
    seq = decode(code)
    assert seq[10].operands[0].imm == 0
    kind, source, targets = tree_operation(seq)
    assert kind == "clear" and "s->buf[s->len]=0" in source
    assert targets["_release"] == seq[-2].operands[0].imm
    assert tree_operation(decode(code.replace("e80b", "e80a"))) is None
