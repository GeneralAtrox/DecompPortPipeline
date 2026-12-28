"""Synthetic x86 guarded dispatch fixtures with distinct direct targets."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_guarded_calls import guarded_calls


def recognize(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    instructions = list(md.disasm(bytes.fromhex(code), 0x1000))
    return guarded_calls(instructions)


def fixture(first, second, third):
    # Patch short branches to the starts of the two paths.
    a, b, c = map(bytes.fromhex, (first, second, third))
    prefix = bytearray(a)
    for pos, target in [(i, len(a) if x == 0xAB else len(a)+len(b))
                        for i, x in enumerate(a) if x in (0xAB, 0xAC)]:
        prefix[pos] = target - pos - 1
    return (prefix + b + c).hex()


PAYLOAD = fixture(
    "83ec20 56 8b3500200000 85f6 75ab 393504200000 74ac",
    "53 8b1d04300000 57 8b3d00300000 8d442434 50 8d4c2434 51 8d4c2414 "
    "e810000000 8d44240c 99 52 50 53 57 ffd6 83c410 5f 5b 5e 83c420 c3",
    "8b54242c 8b442428 52 50 e820000000 83c408 5e 83c420 c3",
)

PAIR = fixture(
    "56 57 8b7c240c 83ff02 8bf1 75ac 8b06 ff5014 85c0 74ac 8b16 8bce ff5210 85c0 74ac",
    "6a23 8bce e810000000 50 e820000000 83c408 8bf8 57 8bce e830000000 8bc7 5f 5e c20400",
    "57 8bce e840000000 5f 5e c20400",
)


def test_payload_preserves_both_words_and_lookup_order():
    kind, source, bindings, offsets, tails = recognize(PAYLOAD)
    assert kind == "payload" and not tails
    assert bindings["_hook"] == 0x2000 and bindings["_context"] == 0x3000
    assert offsets == {"_hook": (0, 4), "_context": (0, 4)}
    assert len(set(bindings.values())) == 4
    assert source.index("saved = context") < source.index("payload(&a, &b)")
    assert "f(saved, (Wide)(int)&payload)" in source


def test_payload_near_misses():
    for old, new in [("04200000", "08200000"), ("04300000", "00300000"),
                     ("ffd6", "ffd7"), ("83c410", "83c40c"), ("83ec20", "83ec18"),
                     ("7508", "7507")]:
        assert old in PAYLOAD
        assert recognize(PAYLOAD.replace(old, new)) is None


def test_virtual_slots_and_fallback():
    kind, source, bindings, offsets, tails = recognize(PAIR)
    assert kind == "virtual_pair" and not offsets and not tails
    assert "mode == 2 && test() && test2()" in source
    assert "make(get(), 35)" in source
    assert source.index("int test2()") < source.index("int test()")
    assert len(set(bindings.values())) == 4


def test_virtual_near_misses():
    for old, new in [("ff5014", "ff5010"), ("ff5210", "ff5211"),
                     ("ff5210", "ff5010"), ("c20400", "c20800"), ("83c408", "83c404")]:
        assert recognize(PAIR.replace(old, new)) is None
    assert recognize(PAIR[:-6]) is None
