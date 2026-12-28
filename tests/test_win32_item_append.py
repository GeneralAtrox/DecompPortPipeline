"""Synthetic VC71 store ordering and typed item construction."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_factory import allocation_candidate, factory
from matching.win32_item_append import ItemAppend, identify


def decode(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


@pytest.mark.parametrize("order", ["first", "last"])
def test_ordered_header(order):
    head = "c70600304000 "
    stores = "897e10 897e14 f30f114618 "
    block = head + stores if order == "first" else stores + head

    def make(other):
        return decode("e800000000 " + block + "e800000000 6a20 e800000000 "
                      "e8deffffff " + other + "e8deffffff f6c302 c20400")

    seq = make(block)
    # Both paths construct and destroy the same temporary.
    assert seq[0].operands[0].imm == seq[8].operands[0].imm
    result = allocation_candidate(seq, ordered=True)
    src, tg = result
    assert tg["_header"] == 0x403000
    assert (src.index("head=header;") < src.index("m16=0;")) == (order == "first")
    assert ("volatile float m24;" in src) == (order == "last")
    assert allocation_candidate(make(stores + head if order == "first" else head + stores),
                                ordered=True) is None


def test_bad_order():
    with pytest.raises(ValueError):
        factory(32, [10, 20, 30, 10, 20], 256, clears=[16], order="unknown")


@pytest.mark.parametrize("scalar", ["int", "float", "unsigned char"])
def test_append_argument(scalar):
    src = ItemAppend(7, scalar, 20).source()
    assert f"void Self::run({scalar} a)" in src
    assert "kind=7;" in src and "gap[20]" in src
    assert "insert(end(),1,&p)" in src
    with pytest.raises(ValueError):
        ItemAppend(7, scalar, 13).source()
    assert identify(decode("c20400")) is None


def test_infer_scalar_and_bindings():
    seq = decode("53 56 57 6a18 8bf9 e800000000 8bf0 83c404 85f6 7400 8bce "
                 "e800000000 8b442410 c70600304000 c7461007000000 894614 "
                 "8bde eb00 33db 8b7714 85f6 8d4f10 " + "90 " * 27 +
                 "e800000000 5f 5e 5b c20400")
    model, tg = identify(seq)
    assert model == ItemAppend(7, "int", 16)
    assert tg["_header"] == 0x403000
    assert tg["??0Base@@QAE@XZ"] == seq[11].address + 5
    seq[11] = decode("ffd0")[0]
    assert identify(seq) is None
