"""Synthetic VC71 stream reader shapes and source generation."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_counted_read import CountedRead, identify


def shape(inline=False, changes=None):
    code = ["90"] * (53 if inline else 34)
    edits = {5: "6800300000", 6: "6a04", 10: "ff5018", -10: "ff5204",
             -9: "037328", -1: "c20c00"}
    if inline:
        edits.update({18: "b900400000", 26: "a300500000", 28: "6a38", 37: "a300500000"})
    for i in ([19, 21, 23, 29, 34] if inline else [18]):
        edits[i] = "e800000000"
    for i, data in edits.items():
        code[i] = data
    code[-6] = "7c%02x" % (254 - len(bytes.fromhex("".join(code[18:-6]))))
    for i, data in (changes or {}).items():
        code[i] = data
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex("".join(code)), 0x1000))


def test_count_is_a_local_and_stride_is_reloaded():
    model, targets = identify(shape())
    assert model == CountedRead(24, 4, 40)
    assert targets["_label"] == 0x3000 and set(targets) == {"_label", "_get"}
    src = model.source()
    assert "io->read(&count,4,label)" in src and "p += d->size" in src


def test_inlined_cache_and_constructor():
    model, targets = identify(shape(True))
    assert model == CountedRead(24, 4, 40, 56)
    assert targets["_name"] == 0x4000 and targets["_cached"] == 0x5000
    assert "char pad[52]" in model.source()
    assert "cached = new Service" in model.source()


@pytest.mark.parametrize("change", [
    {6: "6a08"}, {-6: "7c00"}, {-9: "037329"}, {-10: "ff5004"},
    {37: "a304500000"}, {28: "6a39"}, {-1: "c20800"},
])
def test_reject_inconsistent_stream_shape(change):
    assert identify(shape(True, change)) is None
