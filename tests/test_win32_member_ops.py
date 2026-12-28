"""VC71 list insertion and embedded dispatch recognition."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_member_ops import MemberOperation, identify


def decode(code):
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    return list(decoder.disasm(bytes.fromhex(code), 0x400000))


INSERT = ("8b8100020000 85c0 8b542404 7416 8bff 3bc2 740c 8b8080010000 "
          "85c0 75f2 eb04 85c0 7519 8b8100020000 898280010000 "
          "83810402000001 899100020000 c20400")


def test_insert():
    model = identify(decode(INSERT))
    assert model == MemberOperation("insert", 512, 384)
    assert "while (p && p != x)" in model.source()
    assert "Node *volatile head" in model.source()


@pytest.mark.parametrize("old,new", [
    ("7416", "7415"), ("75f2", "75f0"), ("898280", "898284"),
    ("838104", "838108"), ("899100", "899104"), ("c20400", "c20800"),
])
def test_reject_inconsistent_insert(old, new):
    assert identify(decode(INSERT.replace(old, new))) is None


def test_embedded_virtual_tail():
    model = identify(decode("8b4120 83c120 ff600c"))
    assert model == MemberOperation("dispatch", 32, 12)
    assert model.source().count("virtual ") == 4
    assert "target.invoke()" in model.source()


@pytest.mark.parametrize("code", [
    "8b4120 83c124 ff600c", "8b4120 83c120 ff600d", "8b4120 83c120 ff620c",
    "8b4120 83c120 ff500c", "8b4120 83c120 ffe0",
])
def test_reject_unrelated_dispatch(code):
    assert identify(decode(code)) is None
