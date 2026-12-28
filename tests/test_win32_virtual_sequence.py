"""Synthetic VC71 virtual sequence candidates."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_virtual_sequence import identify, VirtualSequence


def decode(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


DRAIN = ("56 57 8bf9 8b07 ff501c 8bf0 85f6 742a 90 "
         "8b17 56 8bcf ff5230 85f6 740e 8bce e800000000 56 e800000000 "
         "83c404 8b07 8bcf ff501c 8bf0 85f6 75d7 5f 5e c3")
EQUAL = ("56 8bf1 8b4c2408 8b01 57 ff5014 8b16 8bce 8bf8 ff5214 "
         "33c9 3bf8 0f94c1 5f 5e 8bc1 c20400")


def test_drain_reuses_first_and_binds_delete():
    model, targets = identify(decode(DRAIN))
    assert model == VirtualSequence("drain", 28, 48)
    assert set(targets) == {"??1Node@@QAE@XZ", "??3@YAXPAX@Z"}
    assert "remove(p); delete p;" in model.source()


@pytest.mark.parametrize("old,new", [
    ("ff501c", "ff5020"), ("ff5230", "ff521c"), ("83c404", "83c408"),
    ("ff5230", "ff5231"), ("75d7", "74d7"),
])
def test_inconsistent_drain(old, new):
    assert identify(decode(DRAIN.replace(old, new, 1))) is None


def test_virtual_equality_uses_same_slot():
    model, targets = identify(decode(EQUAL))
    assert model == VirtualSequence("equal", 20)
    assert not targets
    assert "x->key() == key()" in model.source()
    assert identify(decode(EQUAL.replace("ff5214", "ff5218"))) is None


def test_nested_calls():
    assert "p->set(p->size()-1,x)" in VirtualSequence("last", 4, 8, 12).source()
    assert "use(convert(x)); p.put(x)" in VirtualSequence("forward", 8, offset=16).source()
    assert "bytes[32]" in VirtualSequence("lookup", 8, offset=32).source()
    with pytest.raises(ValueError):
        VirtualSequence("last", 8, 8, 12).source()
    with pytest.raises(ValueError):
        VirtualSequence("lookup", 7, offset=12).source()
