from types import SimpleNamespace

from matching.win32_numeric import consumes_float_return, division, float_test


def ins(op, args="", address=1):
    return SimpleNamespace(mnemonic=op, op_str=args, address=address)


def test_float_test_all_masks():
    # Truth sets in greater, less, equal, unordered order.
    truth = {
        "false": (), "true": (0, 1, 2, 3),
        "fx>fy": (0,), "fx<fy": (1,), "fx==fy": (2,),
        "fx>=fy": (0, 2), "fx<=fy": (1, 2), "fx!=fy": (0, 1, 3),
        "(fx<fy || fx>fy)": (0, 1), "!(fx<fy || fx>fy)": (2, 3),
        "(fx==fx && fy==fy)": (0, 1, 2), "(fx!=fx || fy!=fy)": (3,),
        "!(fx<=fy)": (0, 3), "!(fx>=fy)": (1, 3),
        "!(fx<fy)": (0, 2, 3), "!(fx>fy)": (1, 2, 3),
    }
    for mask in range(256):
        for cc in ("p", "np", "e", "ne", "z", "nz"):
            actual = truth[float_test(mask, cc)]
            for index, flags in enumerate((0x02, 0x03, 0x42, 0x47)):
                value = flags & mask
                parity = bin(value).count("1") % 2 == 0
                expected = dict(p=parity, np=not parity, e=not value, z=not value,
                                ne=bool(value), nz=bool(value))
                assert (index in actual) == expected[cc]
    assert float_test(0x44, "np") == "fx==fy"
    assert float_test(0x44, "p") == "fx!=fy"
    assert float_test(0x44, "a") is None
    assert float_test(256, "e") is None


def test_float_return_depth():
    seq = [ins("fld", "[eax]"), ins("fxch", "st(1)", 2)]
    assert consumes_float_return(seq, set())
    assert not consumes_float_return(seq, {2})
    assert not consumes_float_return([ins("call")] + seq, set())
    assert not consumes_float_return([ins("fld1")] + seq, set())
    assert not consumes_float_return([ins("fld1"), ins("fstp")], set())
    assert consumes_float_return([ins("fld1"), ins("fstp"), ins("fstp")], set())
    assert not consumes_float_return([ins("jne"), ins("fst")], set())


def test_division_requires_matching_high_half():
    zero = ins("xor", "edx, edx")
    assert division("div", 4, zero, "*(U*)eax") == (
        "divisor = *(U*)eax", "edx = eax % divisor", "eax = eax / divisor")
    assert division("idiv", 4, ins("cdq"), "ecx")[1:] == (
        "edx = (int)eax % (int)divisor", "eax = (int)eax / (int)divisor")
    assert division("div", 4, ins("cdq"), "eax") is None
    assert division("idiv", 4, zero, "eax") is None
    assert division("div", 2, zero, "ax") is None
    assert division("div", 4, None, "ecx") is None


def test_scalar_storage_boundaries():
    from matching.win32_numeric import scalar_source

    source = """void run() {
    U eax, xmm0, xmm1;
    xmm0 = *(U*)(eax + 4);
    xmm1 = g_1234;
    fxbits = F(xmm0) + F(xmm1);
    xmm0 = *(U*)&fxbits;
    *(U*)(eax) = xmm0;
    xmm1 = 0;
    fy = F(a1);
}
"""
    assert scalar_source(source) == """void run() {
    U eax;
    float xmm0, xmm1;
    xmm0 = *(float*)(eax + 4);
    xmm1 = *(float*)&g_1234;
    fxbits = xmm0 + xmm1;
    xmm0 = fxbits;
    *(float*)(eax) = xmm0;
    xmm1 = 0.0f;
    fy = *(float*)&a1;
}
"""
    assert scalar_source(source.replace("xmm1 = 0;", "xmm1 = eax + 4;")) is None
    assert scalar_source(source.replace("F(xmm0)", "xmm0")) is None
    assert scalar_source("void run() {}") is None
