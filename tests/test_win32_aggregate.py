"""Synthetic VC71 layouts. Recognition alone never verifies a match."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_aggregate import aggregate_operation


def recognize(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return aggregate_operation(list(md.disasm(bytes.fromhex(code), 0x1000)))


def test_fetch_hidden_result():
    body = "8b442404 83c120 56 8b31 8bd0 8932 8b7104 897204 8b4908 894a08 5e "
    for size, args in [("04", ""), ("08", "unsigned"), ("0c", "unsigned, unsigned")]:
        kind, source, refs = recognize(body + "c2" + size + "00")
        assert kind == "fetch" and not refs
        assert "words[3]" in source and f"run({args})" in source
    assert recognize(body + "c3") is None
    assert recognize(body + "c20600") is None


def test_store():
    code = "56 8b742408 57 8d7920 b910000000 f3a5 5f 5e c20400"
    kind, source, refs = recognize(code)
    assert kind == "store" and "words[16]" in source and "pad[32]" in source
    assert not refs and recognize(code.replace("8d7920", "8d7820")) is None


def test_fill_requires_consistent_stride():
    code = ("8b442404 8b542408 3bc2 7416 53 8b5c2410 56 57 8bf8 83c030 "
            "3bc2 b90c000000 8bf3 f3a5 75f0 5f 5e 5b c3")
    kind, source, refs = recognize(code)
    assert kind == "fill" and "words[12]" in source and not refs
    assert recognize(code.replace("83c030", "83c034")) is None


def test_direct_predicate():
    code = "8b442404 8b4810 8b4908 e810000000 f7d8 1bc0 24fe 83c002 c3"
    kind, source, refs = recognize(code)
    assert kind == "predicate" and refs == {"?test@C@@QAEHXZ": 0x101f}
    assert "pad[16]" in source and "pad[8]" in source
    assert recognize(code.replace("e810000000", "ffd0")) is None


def test_unlink_requires_consistent_next_field():
    code = ("8b01 56 8b742408 3bc6 7514 8b4610 834104ff 8901 c7461000000000 "
            "5e c20400 85c0 7423 8b5010 3bd6 740a 8bc2 85c0 75f3 5e c20400 "
            "8b5610 895010 834104ff c7461000000000 5e c20400")
    kind, source, refs = recognize(code)
    assert kind == "unlink" and "pad[16]" in source and not refs
    assert recognize(code.replace("895010", "895014")) is None
