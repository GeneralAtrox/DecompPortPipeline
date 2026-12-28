"""Synthetic input for VC71 iterator and output forwarding recognition."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_traversal import forward_outputs, iterator_step


def decode(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x1000))


def comparisons(backward):
    eax = "80781900 "
    edx = "807a1900 "
    entry = "7401 " if backward else "7501 "
    side = "3b10 " if backward else "3b5008 "
    return ("8b01 " + eax + entry + edx + eax * 3 + side
            + eax * (1 + backward) + "90 " * 15 + "c3")


def test_iterator_directions():
    for backwards in (True, False):
        name, src, targets = iterator_step(decode(comparisons(backwards)))
        assert name == ("previous" if backwards else "next")
        assert not targets and "payload[13]" in src
        assert ("p=p->right; return;" in src) == backwards
        assert ("if (!q->nil) p=q;" in src) == backwards


def test_iterator_inconsistent_fields():
    code = comparisons(False)
    for bad in (code.replace("7819", "7818", 1), code.replace("3b5008", "3b10"),
                code.replace("7a19", "7819"), code.replace("1900", "1901")):
        assert iterator_step(decode(bad)) is None


OUTPUT = ("83ec10 56 57 8bf1 8d442408 50 8d4c2410 51 8d542418 52 8d442420 50 "
          "8bce e810000000 8b7e34 8bce e820000000 8b4c2408 8b54240c f7d8 1bc0 "
          "83c001 50 8b442414 51 8b4c241c 52 50 51 8bcf e830000000 8bce "
          "e840000000 5f 5e 83c410 c3")


def test_forwarded_slots_and_calls():
    seq = decode(OUTPUT)
    name, src, refs = forward_outputs(seq)
    assert name == "outputs" and "pad[52]" in src
    assert src.index("sink=target") < src.index("!query()")
    assert list(refs.values()) == [i.operands[0].imm for i in seq if i.mnemonic == "call"]


def test_forwarded_slot_refusals():
    for bad in (OUTPUT.replace("2418", "2414"), OUTPUT.replace("8b7e34", "8b7e35"),
                OUTPUT.replace("e820000000", "ffd0")):
        assert forward_outputs(decode(bad)) is None
