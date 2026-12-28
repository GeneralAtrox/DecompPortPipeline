"""Synthetic VC71 bit access and conditional-result instructions."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_bit_fields import bit_fields
from matching.win32_conditional import conditional_value


def decode(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


def test_storage_inference():
    result = list(bit_fields(decode("8a4112 c1e803 2401 c3")))
    assert len(result) == 9
    assert all(x[0] == "bit_read" and "low:3" in x[1] for x in result)
    assert any("unsigned short" in x[1] for x in result)
    assert any("unsigned char low:" in x[1] for x in result)
    inverted = list(bit_fields(decode("8a4112 f6d0 83e001 c3")))
    assert all("return !flag;" in t[1] for t in inverted) and inverted


def test_store_width_and_offset():
    code = "8b442404 8d148500000000 325115 83e204 66315115 c20400"
    result = list(bit_fields(decode(code)))
    assert len(result) == 3
    assert all("unsigned short low:2, flag:1" in r[1] for r in result)
    for bad in [code.replace("5115 83", "5114 83"), code.replace("e204", "e206"),
                code.replace("c20400", "c20800")]:
        assert not list(bit_fields(decode(bad)))


def test_reject_wrong_base_or_shift():
    for code in ("8a4212 c1e803 2401 c3", "8a4112 c1e808 2401 c3",
                 "8a4112 d3e8 2401 c3", "8a4112 c1e803 2403 c3"):
        assert not list(bit_fields(decode(code)))


def test_negative_delta_low_byte():
    code = "8b01 ff5018 f7d8 1bc0 24fb 83c00a c3"
    kind, source, targets, _, _ = next(conditional_value(decode(code)))
    assert kind == "select_value" and not targets
    assert "check() ? 5 : 10" in source and source.count("reserved") == 6
    for bad in [code.replace("1bc0", "1bc1"), code.replace("5018", "5019"),
                code.replace("24fb", "20d0")]:
        assert not list(conditional_value(decode(bad)))


def test_virtual_argument_and_subtraction():
    s = decode("8b4c2404 8b01 ff5014 83e802 f7d8 1bc0 83c001 c3")
    source = next(conditional_value(s))[1]
    assert "run(Target *p)" in source and "p->check() != 2 ? 0 : 1" in source


def test_global_and_self_choices():
    s = decode("a100203000 f7d8 1bc0 230510203000 c3")
    kind, _, bindings, offsets, _ = next(conditional_value(s))
    assert kind == "select_data" and bindings == {"_cond": 0x302000, "_val": 0x302010}
    assert offsets == {"_cond": (0,), "_val": (0,)}
    s = decode("8b4110 f7d8 1bc0 23c1 c3")
    assert "field ? this : 0" in next(conditional_value(s))[1]


def test_symbolic_address_and_two_arguments():
    s = decode("8b4910 8b01 ff5018 f6d8 1bc0 2500105000 c3")
    _, source, bindings, offsets, _ = next(conditional_value(s))
    assert "(int)&value" in source
    assert bindings == {"_value": 0x501000} and offsets == {"_value": (0,)}
    s = decode("8b442408 8b4c2404 5051 e821000000 83c408 f7d8 1bc0 83c001 c3")
    _, source, bindings, _, _ = next(conditional_value(s))
    assert "test(a, b)" in source and bindings["_test"] == 0x1030
