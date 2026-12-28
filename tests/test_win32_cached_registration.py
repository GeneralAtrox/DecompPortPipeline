"""Synthetic VC71 operand fixtures for the cached registration recognizer."""
from types import SimpleNamespace

from matching.win32_cached_registration import _SHAPE, cached_registration


def immediate(n):
    return SimpleNamespace(type=2, imm=n)


def absolute(n):
    addr = SimpleNamespace(base=0, index=0, segment=0, disp=n)
    return SimpleNamespace(type=3, mem=addr)


def fixture():
    seq = [SimpleNamespace(mnemonic=m, operands=[immediate(0x1000+j), immediate(0x2000+j)],
                           op_str=str(j)) for j, m in enumerate(_SHAPE.split())]
    for j in (33, 55):
        seq[j] = seq[30]
    seq[53] = seq[31]
    for a, b in [(14, 18), (40, 51)]:
        seq[a].operands[0] = absolute(0x3000+a)
        seq[b].operands[0] = absolute(0x3000+a)
    seq[68].operands[1] = absolute(0x4000)
    for j, n in [(42, 64), (58, 8), (59, 3), (64, 1)]:
        seq[j].operands[0] = immediate(n)
    seq[60].operands[1] = immediate(100)
    return seq


def test_cache_layout_and_bindings():
    kind, src, refs, offsets, tails = cached_registration(fixture())
    assert kind == "cached" and not tails
    assert "value[24]" in src and "storage[64]" in src and "pad[100]" in src
    assert "if (!cached) cached = new Info;" in src
    assert refs["_cached"] == 0x3000+40 and refs["_top"] == 0x4000
    assert refs["??2@YAPAXI@Z"] == 0x1000+43
    assert len(refs) == 21 and len(offsets) == 8


def test_reject_inconsistent_bindings():
    for j in (18, 51):
        s = fixture()
        s[j].operands[0] = absolute(0x4004)
        assert cached_registration(s) is None
    for j in (33, 53, 55):
        s = fixture()
        s[j] = SimpleNamespace(**vars(s[j]))
        s[j].op_str = "different"
        assert cached_registration(s) is None
    s = fixture()
    s[35].operands[0] = absolute(0x5000)
    assert cached_registration(s) is None
    assert cached_registration(s[:-1]) is None
