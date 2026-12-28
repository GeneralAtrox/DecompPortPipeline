"""Synthetic VC71 float store and argument candidates."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_zero_float import ZeroFloat, identify


def decode(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


INIT = ("56 8bf1 e800000000 0f57c0 33c0 c70600300000 894638 89463c "
        "f30f114640 884610 8bc6 5e c3")
FORWARD = ("56 57 8bf1 e800000000 8b7c240c 8b06 57 8bce ff5010 "
           "0f57c0 8b16 6a00 8d442410 50 57 8bce f30f11442418 ff5214 "
           "8b16 6a01 8bce ff5208 5f b801000000 5e c20400")


def test_ordered_initialize():
    model, targets = identify(decode(INIT))
    assert targets["_table"] == 0x3000
    assert model.stores[-2:] == ((64, "float", 0), (16, "char", 0))
    assert model.source().index("m64 = 0;") < model.source().index("m16 = 0;")


def test_reference_argument():
    model, targets = identify(decode(FORWARD))
    assert model.slots == (16, 20, 8)
    assert "const float &" in model.source()
    assert targets == {"?init@Self@@QAEXXZ": 0x1009}


@pytest.mark.parametrize("code", [
    INIT.replace("33c0", "33c9"), INIT.replace("0f57c0", "0f57c1"),
    FORWARD.replace("8d442410", "8d442414"), FORWARD.replace("ff5214", "ff5210"),
    FORWARD.replace("ff5208", "ff5308"),
])
def test_unrelated_register_or_slot(code):
    assert identify(decode(code)) is None


def test_refuse_overlapping_fields():
    with pytest.raises(ValueError):
        ZeroFloat(stores=((12, "float", 0), (13, "char", 0))).source()
