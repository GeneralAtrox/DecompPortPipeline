"""Synthetic allocator and imported lock call patterns."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_locked_pool import identify


IMPORTS = {0x2000: "EnterCriticalSection", 0x2004: "LeaveCriticalSection"}
CODE = ("51 56 6800300000 8bf1 ff1500200000 837e0c00 90 90 53 8b5e14 "
        "8d045b 8d0c8504000000 51 e800000000 83c404 85c0 7400 57 "
        "6800400000 53 8d7804 6a0c 57 8918 e800000000 e800000000 "
        + "90 " * 25 + "6800300000 ff1504200000 5e 59 c3")


def decode(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


def test_lock_and_constructor_binding():
    pool = identify(decode(CODE), IMPORTS)
    assert pool.stride == 12 and pool.guard == 0x3000
    assert pool.targets()["??0Node@@QAE@XZ"] == 0x4000
    assert "payload[8]" in pool.source()
    assert pool.source().index("head=head->next") < pool.source().index("++used")
    assert identify(decode(CODE), {}) is None


@pytest.mark.parametrize("old,new", [
    ("6800300000", "6800500000"), ("6a0c", "6a10"), ("850400", "850800"),
    ("ff150420", "ff150020"), ("8b5e14", "8b7e14"), ("59 c3", "59 c20400"),
])
def test_incompatible_pool(old, new):
    assert identify(decode(CODE.replace(old, new, 1)), IMPORTS) is None
