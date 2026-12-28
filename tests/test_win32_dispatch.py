"""Synthetic dispatch tests. Acceptance still requires compiled byte comparison."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_dispatch import dispatch_source


def recognize(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return dispatch_source(list(md.disasm(bytes.fromhex(code), 0x1000)))


def test_guard():
    code = "83792000 7408 8b4920 8b01 ff600c 32c0 c3"
    kind, text, targets = recognize(code)
    assert kind == "guard" and not targets
    assert "bool invoke()" in text and text.count("reserved") == 3
    assert "pad[32]" in text
    assert recognize(code.replace("ff600c", "ff600b")) is None
    assert recognize(code.replace("ff600c", "ffe0")) is None


def test_guarded_local_and_distinct_flag():
    _, src, _ = recognize("8b4910 85c9 7405 8b01 ff6014 33c0 c3")
    assert "q->invoke()" in src
    _, src, _ = recognize("83790400 7505 33c0 c20400 8b4920 8b01 ff600c")
    assert "if (!enabled)" in src and "invoke(a0)" in src and "gap[24]" in src


def test_indexed():
    code = "8b4118 8b4c8108 8b11 ff6214"
    kind, src, targets = recognize(code)
    assert kind == "indexed" and "items[4]" in src and not targets
    assert recognize(code.replace("4c81", "4c41")) is None
    assert recognize(code.replace("4118", "4108")) is None
    assert "items[]" in recognize(code.replace("4118", "4104"))[1]


def test_global():
    code = "a100204000 8b4810 8b4118 8b10 89442404 ff6220"
    kind, src, targets = recognize(code)
    assert kind == "global" and targets == {"_root": 0x402000}
    assert "pad[32]" in src and "table->invoke(p)" in src


def test_lazy_shared_slot():
    code = ("56 8bf1 837e1400 7528 8b4608 8b4818 51 e810000000 8b4e0c 83c404 "
            "894614 8b10 51 8bc8 ff5208 8b4e14 8b4610 8b11 50 ff5210 8b4e14 8b11 5e ff6208")
    kind, src, targets = recognize(code)
    assert kind == "lazy" and "_make" in targets
    assert "return p->initA(value)" in src and "invoke" not in src
    assert recognize(code.replace("ff5210", "ff5208")) is None
