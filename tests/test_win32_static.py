"""Synthetic static lifetimes with separate cleanup and storage checks."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_static import CLEANUP, DTOR, OBJECT, GUARD, identify


def decode(hex_text):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(hex_text), 0x1000))


MAIN = ("b801000000840528300000753b0905283000006a00b900400000e800100000"
        "50b900300000e800100000800d05300000206800500000c7050030000000600000"
        "e80010000083c404b800300000c3")
EXIT = bytes.fromhex("b900300000e9f6cfffff")


def test_cleanup_uses_the_same_object_and_signed_displacement():
    bindings = identify(decode(MAIN), lambda a: EXIT if a == 0x5000 else None)
    assert bindings[CLEANUP] == 0x5000
    assert bindings[DTOR] == 0x2000
    assert bindings[OBJECT] == 0x3000
    assert bindings[GUARD] == 0x3028


@pytest.mark.parametrize("code", [None, EXIT[:-1], bytes.fromhex("b904300000e9f6cfffff"),
                                  bytes.fromhex("b900300000e8f6cfffff")])
def test_reject_absent_or_unrelated_cleanup(code):
    assert identify(decode(MAIN), lambda _: code) is None


@pytest.mark.parametrize("changed", [MAIN.replace("28300000", "24300000"),
                                     MAIN.replace("753b", "753a"), MAIN[:-2]])
def test_reject_overlapping_guard_and_invalid_flow(changed):
    assert identify(decode(changed), lambda _: EXIT) is None
