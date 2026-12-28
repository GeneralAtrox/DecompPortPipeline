"""Synthetic Win32 return and tail-transfer tests."""
import capstone
import pytest

from matching.win32_flow import guarded_tail
from matching.win32_result import result_variants
from matching.win32_tail import tail_source


def decode(text):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(text), 0x1000))


@pytest.mark.parametrize("width", ["B", "H"])
def test_narrow_result(width):
    src = ("struct Self { U run(); };\nU Self::run() {\n"
           f"    *({width}*)&eax = 3;\n    return eax;\n}}\n")
    variants = dict(result_variants(src))
    assert f"{width} Self::run()" in variants[width]
    assert f"return *({width}*)&eax;" in variants[width]
    assert "return 3;" in variants[width + "_inline"]
    assert "void run();" in variants["void"]


def test_result_side_effects():
    src = "U __stdcall run() {\n    eax = sub_a();\n    return eax;\n}"
    assert "eax = sub_a();" in dict(result_variants(src))["void"]
    assert not list(result_variants(src.replace("return eax;", "return sub_b();")))


def test_guard_stack_args():
    src = guarded_tail(decode("83 79 08 00 74 08 8b 49 08 8b 01 ff 60 10 c2 08 00"))
    assert "volatile U" in src and "void run(U a0, U a1)" in src
    assert "->invoke(a0, a1)" in src


def test_guard_test_al():
    src = guarded_tail(decode("8b 49 04 85 c9 74 05 8b 01 ff 60 10 32 c0 c3"))
    assert "unsigned char Self::run()" in src
    assert "if (!p) return 0;" in src and "volatile" not in src


@pytest.mark.parametrize("code", [
    "83 79 08 00 74 07 8b 49 08 8b 01 ff 60 10 c3",
    "83 79 08 00 74 08 8b 49 08 8b 01 ff 60 10 c2 05 00",
    "8b 49 04 85 c0 74 05 8b 01 ff 60 10 32 c0 c3",
])
def test_guard_rejects_wrong_branch_cleanup_or_test(code):
    assert guarded_tail(decode(code)) is None


def test_receiver_adjustment_and_chain():
    assert "this + (4)" in tail_source(decode("8b 41 04 83 c1 04 ff 60 04"))
    assert tail_source(decode("8b 41 08 83 c1 04 ff 60 04")) is None
    chain = tail_source(decode("8b 41 08 8b 48 04 8b 11 ff 62 0c"))
    assert "p + (8)" in chain and "p + (4)" in chain
    assert tail_source(decode("8b 41 08 8b 4a 04 8b 11 ff 62 0c")) is None


def test_indirect_memory_target():
    assert "g_12345678" in tail_source(decode("ff 25 78 56 34 12"))
    assert "Callback" in tail_source(decode("ff 61 04"))
    assert tail_source(decode("ff 24 81")) is None
    assert tail_source(decode("ff e0")) is None
