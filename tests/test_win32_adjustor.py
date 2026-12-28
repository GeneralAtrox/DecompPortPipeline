"""Synthetic secondary-base thunks with external and invalid tail targets."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_adjustor import Adjustor, identify


def decode(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


@pytest.mark.parametrize("code,amount", [("83e904", 4), ("83e940", 64), ("81e980000000", 128)])
def test_virtual_adjustment(code, amount):
    model, targets = identify(decode(code + "e910000000"))
    assert model.displacement == amount
    assert list(targets.values()) == [0x1015 + len(code)//2]
    assert ("char pad" in model.source()) == (amount > 4)
    assert "Self : Primary, Secondary" in model.source()


@pytest.mark.parametrize("code", [
    "83e904e9f8ffffff", "83e904e9fcffffff", "83e904ffd0", "83e904ffe0",
    "83e904e810000000", "83e804e910000000", "83e906e910000000",
    "83e900e910000000", "83e9fce910000000", "83e904e91000000090",
])
def test_skip_unrelated_body(code):
    assert identify(decode(code)) is None


def test_refuse_invalid_layout():
    with pytest.raises(ValueError):
        Adjustor(3).source()
