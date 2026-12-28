"""Synthetic 32-bit mode-controlled stream operations."""
import capstone
import pytest

from matching.win32_transfers import Transfer, source, transfer_sequence, _stamp


def decode(hexcode):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    decoder.detail = True
    return list(decoder.disasm(bytes.fromhex(hexcode), 0x1000))


PREFIX = "56 8b742408 57 56 8bf9 e801010000 "
TRANSFER = "833e00 8d471c 6a04 8bce 50 750a e800020000 5f 5e c20400 e800030000 5f 5e c20400"


def test_basic():
    fields, targets = transfer_sequence(decode(PREFIX + TRANSFER))
    assert fields == [Transfer(28, 4)]
    assert set(targets.values()) == {0x110f, 0x1220, 0x132a}
    assert "storage[32]" in source(fields)


@pytest.mark.parametrize("old,new", [
    ("750a", "7509"), ("6a04", "6a00"), ("8d471c", "8d461c"), ("833e00", "833e01"),
    ("e800020000", "e900020000"), ("c20400", "c20800"),
])
def test_bad_transfer(old, new):
    assert transfer_sequence(decode(PREFIX + TRANSFER.replace(old, new))) is None


def test_reference_then_transfer():
    fields, tg = transfer_sequence(decode(PREFIX + "8d4710 50 8bce e87f000000 " + TRANSFER))
    assert fields == [Transfer(16, 4, True), Transfer(28, 4)]
    assert len(tg) == 4
    assert source(fields).index("io->reference") < source(fields).index("io->transfer")


def test_duplicate_suffix():
    ref = "83c724 57 8bce e8"
    code = TRANSFER.replace("750a", "7515").replace("5f 5e c20400", "{} 5f 5e c20400")
    fields, tg = transfer_sequence(decode(PREFIX + code.format(ref+"80000000", ref+"6b000000")))
    assert fields == [Transfer(28, 4), Transfer(36, 4, True)]
    assert len(tg) == 4
    assert transfer_sequence(decode(PREFIX + code.format(ref+"80000000", ref+"6c000000"))) is None


def test_timed_fields():
    code = ("833e01 7427 a000203000 88471c ff1500103000 8b0d00203000 "
            "89048d00403000 83c101 83e107 890d00203000 833e00 8d471c")
    s = decode(code)
    imports = {0x301000: ("kernel32.dll", "GetTickCount")}
    targets = {}
    assert not _stamp(s, {}, targets)
    assert _stamp(s, imports, targets) == 8
    assert targets["_times"] == 0x304000 and targets["_cursor"] == 0x302000
    assert not _stamp(decode(code.replace("83e107", "83e106")), imports, {})
    assert not _stamp(decode(code.replace("a00020", "a00420")), imports, {})
    text = source([Transfer(16, 1), Transfer(32, 8, mask=2, inverted=True), Transfer(28, 1, stamp_slots=8)])
    assert "!(storage[16] & 2)" in text and "(cursor + 1) & 7" in text
    assert "storage[40]" in text


def test_invalid_span():
    with pytest.raises(ValueError):
        source([Transfer(1048576, 4)])
