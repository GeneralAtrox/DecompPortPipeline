"""Synthetic VC71 return arithmetic and class-method candidates."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_methods import end_stride, method_tail, small_method


def decode(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


def test_stride_requires_count_and_base():
    assert end_stride(decode("8d14f6 83c414 8d0497")) == 36
    assert end_stride(decode("8bc6 83c414 c1e004 03c7")) == 16
    assert end_stride(decode("8d14f6 8d0497")) is None
    assert end_stride(decode("8bc6 83c414 c1e004")) is None
    assert end_stride(decode("8bc6 83c414 03c7 03c7")) is None
    assert end_stride(decode("8bc2 83c414 03c7")) is None


def test_repeated_argument_and_stride():
    code = ("8b44240c 56 8b74240c 57 8b7c240c 50 51 8b4c241c 51 56 57 "
            "e810000000 8d14f6 83c414 8d0497 5f 5e c20c00")
    kind, src, refs = small_method(decode(code))
    assert kind == "end" and "bytes[36]" in src and "volatile value" in src
    assert set(refs) == {"_transfer"}
    assert small_method(decode(code.replace("241c", "2418"))) is None


def test_field_width_and_offset():
    code = "8b442404 c1e005 334110 83e060 314110 c20400"
    kind, src, _ = small_method(decode(code))
    assert kind == "flag" and "low:5, field:2" in src
    assert small_method(decode(code.replace("e060", "e050"))) is None
    assert small_method(decode(code.replace("314110", "314114"))) is None
    _, src, _ = small_method(decode("8b442404 c1e005 324110 83e020 66314110 c20400"))
    assert "unsigned short low:5" in src


def test_virtual_predicate_and_child():
    kind, src, _ = small_method(decode("8b01 ff5008 f6d8 1bc0 83c001 c3"))
    assert kind == "negate" and "bool query()" in src and src.count("virtual void") == 2
    kind, src, _ = small_method(decode("8b4110 33c9 83780803 0f94c1 8bc1 c3"))
    assert kind == "child" and "item->value == 3" in src


def test_tail_requires_consistent_slots():
    code = "56 8bf1 8b06 ff5010 85c0 740f 8b16 56 8bce ff5210 8bc8 e810000000 8bce 5e e920000000"
    kind, src, refs, _, tails = method_tail(decode(code))
    assert kind == "query" and "if (get()) get()->use(this)" in src
    assert tails[0] in refs
    assert method_tail(decode(code.replace("ff5210", "ff5214"))) is None


def test_tag_forwarding():
    code = "8b442408 8b00 50 50 e810000000 83c408 89442408 c744240434120000 e920000000"
    kind, src, refs, _, tails = method_tail(decode(code))
    assert kind == "tag" and "0x1234u" in src
    assert tails == ("_next",) and set(refs) == {"_calc", "_next"}
