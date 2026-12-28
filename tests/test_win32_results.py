import capstone
import pytest

from matching.win32_records import RecordTable
from matching.win32_results import guarded_results


def decode(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


PAIR = "6a07 e800010000 50 e800020000 83c408"
DEFAULT = "33c0 c20400"
SIMPLE = f"837c240401 7513 {PAIR} c20400 {DEFAULT}"


def test_result_binding():
    _, src, tg, offsets, tails = guarded_results(decode(SIMPLE))
    assert "if (arg == 1) return combine(get(), 7);" in src
    assert tg == {"?get@Self@@QAEHXZ": 0x110e, "_combine": 0x1214}
    assert not offsets and not tails


@pytest.mark.parametrize("old,new", [
    ("83c408", "83c404"), ("50 e8", "51 e8"), ("7513", "7413"), ("6a07", "5050"),
])
def test_invalid_pair(old, new):
    assert guarded_results(decode(SIMPLE.replace(old, new))) is None


def test_composed_record_guard():
    code = (f"837c240401 56 8bf1 7530 8b06 ff5004 8b0d00203000 0fb65170 "
            f"6bd220 8d4c0a08 3bc8 7516 6a07 8bce {PAIR[5:]} 5e c20400 33c0 5e c20400")
    insns = decode(code)
    assert guarded_results(insns) is None
    assert guarded_results(insns, RecordTable(8, 36, 3)) is None
    _, src, tg, offsets, _ = guarded_results(insns, RecordTable(8, 32, 3))
    assert "&root->items[root->index] == test1()" in src
    assert tg["_root"] == 0x302000 and offsets == {"_root": (0,)}
