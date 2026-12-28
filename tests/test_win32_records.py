import capstone
import pytest

from matching.win32_records import RecordTable, bounded_layout, indexed_records


def decode(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


GETTER = "8b442404 83f803 7205 33c0 c20400 6bc020 8d440108 c20400"
COMPARE = "a100203000 0fb65070 6bd220 8d440208 33d2 3bc8 0f94c2 8bc2 c3"


def test_reuse_bounded_layout():
    table = bounded_layout(decode(GETTER))
    assert table == RecordTable(8, 32, 3)
    assert table.end == 104
    kind, src, targets, offsets, tails = indexed_records(decode(COMPARE), table)
    assert kind == "receiver" and "items[3]" in src and "gap[8]" in src
    assert targets == {"_root": 0x302000} and offsets == {"_root": (0,)} and not tails
    assert "i >= 3" in indexed_records(decode(GETTER), table)[1]


@pytest.mark.parametrize("old,new", [
    ("7205", "7605"), ("7205", "7204"), ("83f803", "83f800"),
    ("6bc020", "6bd220"), ("6bc020", "6bc0ff"), ("8d440108", "8d440208"),
    ("8d440108", "8d440908"), ("8d440108", "8d448108"), ("c20400", "c20800"),
])
def test_reject_unproven_bounds(old, new):
    assert bounded_layout(decode(GETTER.replace(old, new))) is None


@pytest.mark.parametrize("old,new", [
    ("5070", "5067"), ("6bd220", "6bd224"), ("8d440208", "8d44020c"),
])
def test_inconsistent_use(old, new):
    assert indexed_records(decode(COMPARE.replace(old, new)), bounded_layout(decode(GETTER))) is None


def test_remap():
    code = GETTER.replace("6bc020", "0fb68000203000 6bc020")
    _, src, targets, offsets, _ = indexed_records(decode(code), bounded_layout(decode(GETTER)))
    assert "items[order[i]]" in src
    assert targets == {"_order": 0x302000} and offsets == {"_order": (0,)}
