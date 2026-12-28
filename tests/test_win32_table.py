"""Synthetic guarded initialization and short forwarding bodies."""
import capstone
import pytest

from matching.win32_table import table_source
from matching.win32_tail import short_member


def decode(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


def test_two_guards_and_predicate():
    src, refs = table_source(256, 324, 248, 1024, 8, [16, 32], [1, 2, 2, 3], 32)
    assert src.index("memset(&table") < src.index("if (!ready)") < src.index("check(0x20u)")
    assert refs["_check"] == 1 and refs["?read@Name@@QAEIXZ"] == 2
    assert refs["_table"] == 256 and refs["_parent"] == 3


def test_single_lookup():
    src, refs = table_source(256, 324, 248, 1024, 8, [16], [2, 3])
    assert "table.first" not in src and "table.second" in src and "_check" not in refs


@pytest.mark.parametrize("bits,ready,calls", [
    (256, 240, [1, 1, 3]), (324, 320, [1, 1, 3]), (324, 325, [1, 1, 3]),
    (324, 240, [1, 2, 3]), (324, 240, [1, 1]),
])
def test_disallow_overlapping_state_or_inconsistent_calls(bits, ready, calls):
    with pytest.raises(ValueError):
        table_source(256, bits, ready, 1024, 8, [16, 32], calls)


def test_forward_receiver_and_stack_argument():
    kind, src, refs, tails = short_member(decode("8b4904 85c9 7405 e910000000 c20400"))
    assert kind == "guarded" and "child->act(a0)" in src
    assert refs[tails[0]] == 0x101c
    assert short_member(decode("8b4904 85c9 7404 e910000000 c20400")) is None


def test_transfer_from_edx():
    kind, src, refs, tails = short_member(decode("51 8bca e810000000 c3"))
    assert kind == "receiver" and "__fastcall" in src and not tails
    assert list(refs.values()) == [0x1018]


def test_zero_register_is_required():
    assert "field != 0u" in short_member(decode("33c0 394104 0f95c0 c3"))[1]
    assert short_member(decode("33c0 395104 0f95c0 c3")) is None


def test_jump_requires_direct_destination():
    assert short_member(decode("ffe0")) is None
    assert short_member(decode("e910000000"))[2] == {"_forward": 0x1015}
