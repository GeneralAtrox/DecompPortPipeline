"""Synthetic control-flow and field checks for VC71 counter candidates."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_checked_counter import CheckedCounter, identify


CODE = "568bf18b460885c075138b5424088b4e04e81000000084c07503ff46085ec20400"


def decode(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


def test_check_then_increment():
    model, targets = identify(decode(CODE))
    assert model == CheckedCounter(4, 8)
    assert targets == {"@check@8": 0x1026}
    assert "if (!result) ++counter;" in model.source()
    assert "if (value) return (unsigned char)value;" in model.source()


@pytest.mark.parametrize("old,new", [
    ("7513", "7512"), ("7503", "7403"), ("7503", "7504"),
    ("ff4608", "ff460c"), ("8b4e04", "8b4e08"), ("8b4608", "8b5608"),
    ("542408", "54240c"), ("e810000000", "e800000000"), ("c20400", "c20800"),
])
def test_reject_altered_flow_and_layout(old, new):
    assert identify(decode(CODE.replace(old, new))) is None


def test_no_overlapping_members():
    with pytest.raises(ValueError):
        CheckedCounter(4, 4).source()
