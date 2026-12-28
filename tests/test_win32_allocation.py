"""Synthetic VC71 guarded allocation instructions."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_allocation import guarded_allocation


def recognize(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return guarded_allocation(list(md.disasm(bytes.fromhex(code), 0x1000)))


DIRECT = """
803d0040000000 57 8bf9 7540 56 6a20 c6050040000001 e810000000
8bf0 33c0 8bce 8901 894104 894108 89410c 894110 894114 83c404
894118 6a01 89411c e820000000 56 e830000000 83c404 5e 8bc7 5f c3
"""
MEMBER = """
803d0040000000 7540 53 55 56 57 b800500000 33c9 6a40 c6050040000001
8bd8 8be9 e810000000 8bf0 33c0 83c404 b910000000 8bfe f3ab 6a01
8d0c2e ffd3 56 e830000000 83c404 5f 5e 5d 5b c3
"""


def test_direct_clear():
    kind, src, targets, offsets, tails = recognize(DIRECT)
    assert kind == "direct" and "words[8]" in src
    assert offsets == {"_guard": (0,)} and targets["_guard"] == 0x4000
    assert not tails and len(targets) == 4
    assert recognize(DIRECT.replace("894114", "894118")) is None
    assert recognize(DIRECT.replace("6a20", "6a24")) is None


def test_member_clear():
    kind, src, targets, offsets, _ = recognize(MEMBER)
    assert kind == "member" and "storage[56]" in src
    assert targets["?init@T@@QAEXH@Z"] == 0x5000
    assert offsets["?init@T@@QAEXH@Z"] == (0,)
    assert recognize(MEMBER.replace("b910", "b911")) is None
    assert recognize(MEMBER.replace("ffd3", "ffd0")) is None
    assert recognize(MEMBER.replace("c6050040", "c6051040")) is None
