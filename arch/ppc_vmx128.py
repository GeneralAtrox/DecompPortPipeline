"""Vector instructions of the Xbox 360's Xenon processor that capstone does not decode.

VMX128 widens AltiVec to 128 registers by scattering the two or three upper bits of each register
number over the instruction word, in primary opcodes that other PowerPC processors use for other
things. Bit numbers here count from the least significant bit of the word.
"""
from __future__ import annotations

_VA_FORM = {
    32: "vmhaddshs", 33: "vmhraddshs", 34: "vmladduhm", 36: "vmsumubm", 37: "vmsummbm",
    38: "vmsumuhm", 39: "vmsumuhs", 40: "vmsumshm", 41: "vmsumshs", 42: "vsel", 43: "vperm",
    44: "vsldoi", 46: "vmaddfp", 47: "vnmsubfp",
}  # fmt: skip
_COMPARES = {
    6: "vcmpequb", 70: "vcmpequh", 134: "vcmpequw", 198: "vcmpeqfp", 454: "vcmpgefp",
    518: "vcmpgtub", 582: "vcmpgtuh", 646: "vcmpgtuw", 710: "vcmpgtfp", 774: "vcmpgtsb",
    838: "vcmpgtsh", 902: "vcmpgtsw", 966: "vcmpbfp",
}  # fmt: skip
_VX_FORM = {
    0: "vaddubm", 2: "vmaxub", 4: "vrlb", 8: "vmuloub", 10: "vaddfp", 12: "vmrghb", 14: "vpkuhum",
    64: "vadduhm", 66: "vmaxuh", 68: "vrlh", 72: "vmulouh", 74: "vsubfp", 76: "vmrghh",
    78: "vpkuwum", 128: "vadduwm", 130: "vmaxuw", 132: "vrlw", 140: "vmrghw", 142: "vpkuhus",
    206: "vpkuwus", 258: "vmaxsb", 260: "vslb", 264: "vmulosb", 266: "vrefp", 268: "vmrglb",
    270: "vpkshus", 322: "vmaxsh", 324: "vslh", 328: "vmulosh", 330: "vrsqrtefp", 332: "vmrglh",
    334: "vpkswus", 384: "vaddcuw", 386: "vmaxsw", 388: "vslw", 394: "vexptefp", 396: "vmrglw",
    398: "vpkshss", 452: "vsl", 458: "vlogefp", 462: "vpkswss", 512: "vaddubs", 514: "vminub",
    516: "vsrb", 520: "vmuleub", 522: "vrfin", 524: "vspltb", 526: "vupkhsb", 576: "vadduhs",
    578: "vminuh", 580: "vsrh", 584: "vmuleuh", 586: "vrfiz", 588: "vsplth", 590: "vupkhsh",
    640: "vadduws", 642: "vminuw", 644: "vsrw", 650: "vrfip", 652: "vspltw", 654: "vupklsb",
    708: "vsr", 714: "vrfim", 718: "vupklsh", 768: "vaddsbs", 770: "vminsb", 772: "vsrab",
    776: "vmulesb", 778: "vcfux", 780: "vspltisb", 782: "vpkpx", 832: "vaddshs", 834: "vminsh",
    836: "vsrah", 840: "vmulesh", 842: "vcfsx", 844: "vspltish", 846: "vupkhpx", 896: "vaddsws",
    898: "vminsw", 900: "vsraw", 906: "vctuxs", 908: "vspltisw", 970: "vctsxs", 974: "vupklpx",
    1024: "vsububm", 1026: "vavgub", 1028: "vand", 1034: "vmaxfp", 1036: "vslo", 1088: "vsubuhm",
    1090: "vavguh", 1092: "vandc", 1098: "vminfp", 1100: "vsro", 1152: "vsubuwm", 1154: "vavguw",
    1156: "vor", 1220: "vxor", 1282: "vavgsb", 1284: "vnor", 1346: "vavgsh", 1408: "vsubcuw",
    1410: "vavgsw", 1536: "vsububs", 1540: "mfvscr", 1544: "vsum4ubs", 1600: "vsubuhs",
    1604: "mtvscr", 1608: "vsum4shs", 1664: "vsubuws", 1672: "vsum2sws", 1792: "vsubsbs",
    1800: "vsum4sbs", 1856: "vsubshs", 1920: "vsubsws", 1928: "vsumsws",
}  # fmt: skip
_ONE_SOURCE = frozenset(
    "vrefp vrsqrtefp vexptefp vlogefp vrfin vrfiz vrfip vrfim vupkhsb vupkhsh vupklsb vupklsh "
    "vupkhpx vupklpx".split()
)
_WITH_LANE = frozenset("vspltb vsplth vspltw vcfux vcfsx vctuxs vctsxs".split())
_SPLAT_IMMEDIATE = frozenset("vspltisb vspltish vspltisw".split())

_INDEXED = {  # opcode 4, by the bits of _INDEXED_MASK
    0x003: "lvsl128", 0x043: "lvsr128", 0x083: "lvewx128", 0x0C3: "lvx128", 0x183: "stvewx128",
    0x1C3: "stvx128", 0x2C3: "lvxl128", 0x3C3: "stvxl128", 0x403: "lvlx128", 0x443: "lvrx128",
    0x503: "stvlx128", 0x543: "stvrx128", 0x603: "lvlxl128", 0x643: "lvrxl128", 0x703: "stvlxl128",
    0x743: "stvrxl128",
}  # fmt: skip
_INDEXED_MASK, _BINARY_MASK, _COMPARE_MASK, _UNARY_MASK = 0x7F3, 0x3D0, 0x390, 0x7F0
_OP5 = {
    0x010: "vaddfp128", 0x050: "vsubfp128", 0x090: "vmulfp128", 0x0D0: "vmaddfp128",
    0x110: "vmaddcfp128", 0x150: "vnmsubfp128", 0x190: "vmsum3fp128", 0x1D0: "vmsum4fp128",
    0x200: "vpkshss128", 0x210: "vand128", 0x240: "vpkshus128", 0x250: "vandc128",
    0x280: "vpkswss128", 0x290: "vnor128", 0x2C0: "vpkswus128", 0x2D0: "vor128",
    0x300: "vpkuhum128", 0x310: "vxor128", 0x340: "vpkuhus128", 0x350: "vsel128",
    0x380: "vpkuwum128", 0x390: "vslo128", 0x3C0: "vpkuwus128", 0x3D0: "vsro128",
}  # fmt: skip
_OP6_COMPARES = {
    0x000: "vcmpeqfp128", 0x080: "vcmpgefp128", 0x100: "vcmpgtfp128", 0x180: "vcmpbfp128",
    0x200: "vcmpequw128",
}  # fmt: skip
_OP6 = {
    0x050: "vrlw128", 0x0D0: "vslw128", 0x150: "vsraw128", 0x1D0: "vsrw128", 0x280: "vmaxfp128",
    0x2C0: "vminfp128", 0x300: "vmrghw128", 0x340: "vmrglw128",
}  # fmt: skip
_OP6_UNPACK = {0x380: "vupkhsb128", 0x3C0: "vupklsb128"}
_OP6_UNARY = {
    0x330: "vrfim128", 0x370: "vrfin128", 0x3B0: "vrfip128", 0x3F0: "vrfiz128", 0x630: "vrefp128",
    0x670: "vrsqrtefp128", 0x6B0: "vexptefp128", 0x6F0: "vlogefp128",
}  # fmt: skip
_OP6_WITH_LANE = {
    0x230: "vcfpsxws128", 0x270: "vcfpuxws128", 0x2B0: "vcsxwfp128", 0x2F0: "vcuxwfp128",
    0x730: "vspltw128",
}  # fmt: skip
_OP31 = {
    6: "lvsl", 7: "lvebx", 38: "lvsr", 39: "lvehx", 71: "lvewx", 103: "lvx", 135: "stvebx",
    167: "stvehx", 199: "stvewx", 231: "stvx", 359: "lvxl", 487: "stvxl", 519: "lvlx", 551: "lvrx",
    647: "stvlx", 679: "stvrx", 775: "lvlxl", 807: "lvrxl", 903: "stvlxl", 935: "stvrxl",
}  # fmt: skip
VECTOR_OPCODES = frozenset({4, 5, 6})
_FCMPO_MASK, _FCMPO = 0xFC6007FF, 0xFC000040


def vd128(word: int) -> int:
    return word >> 21 & 31 | (word >> 2 & 3) << 5


def va128(word: int) -> int:
    return word >> 16 & 31 | (word >> 5 & 1) << 5 | (word >> 10 & 1) << 6


def vb128(word: int) -> int:
    return word >> 11 & 31 | (word & 3) << 5


def _signed5(value: int) -> int:
    return value - 32 if value & 16 else value


def _vectors(*registers: int) -> str:
    return ", ".join(f"v{register}" for register in registers)


def _indexed(word: int, register: int) -> str:
    base = word >> 16 & 31
    return f"v{register}, {f'r{base}' if base else '0'}, r{word >> 11 & 31}"


def _opcode4(word: int) -> tuple[str, str] | None:
    d, a, b, c = (word >> shift & 31 for shift in (21, 16, 11, 6))
    if word & 0x10:
        registers = _vectors(vd128(word), va128(word), vb128(word))
        return "vsldoi128", f"{registers}, {word >> 6 & 15}"
    if word & 0x20:
        name = _VA_FORM.get(word & 0x3F)
        if name is None or name == "vsldoi" and word & 0x400:
            return None
        if name == "vsldoi":
            return name, f"{_vectors(d, a, b)}, {c}"
        # The two float forms name their second factor, vC, before the addend, vB.
        return name, _vectors(d, a, c, b) if name in ("vmaddfp", "vnmsubfp") else _vectors(d, a, b, c)
    if word & 3 == 3:
        name = _INDEXED.get(word & _INDEXED_MASK)
        return None if name is None else (name, _indexed(word, vd128(word)))
    if word & 0x3FF in _COMPARES:
        dot = "." if word & 0x400 else ""
        return _COMPARES[word & 0x3FF] + dot, _vectors(d, a, b)
    name = _VX_FORM.get(word & 0x7FF)
    if name is None:
        return None
    if name == "mfvscr":
        return name, _vectors(d)
    if name == "mtvscr":
        return name, _vectors(b)
    if name in _ONE_SOURCE:
        return name, _vectors(d, b)
    if name in _WITH_LANE:
        return name, f"{_vectors(d, b)}, {a}"
    if name in _SPLAT_IMMEDIATE:
        return name, f"v{d}, {_signed5(a)}"
    return name, _vectors(d, a, b)


def _opcode5(word: int) -> tuple[str, str] | None:
    registers = vd128(word), va128(word), vb128(word)
    if not word & 0x210:
        return "vperm128", _vectors(*registers, word >> 6 & 7)
    name = _OP5.get(word & _BINARY_MASK)
    return None if name is None else (name, _vectors(*registers))


def _opcode6(word: int) -> tuple[str, str] | None:
    d, a, b, immediate = vd128(word), va128(word), vb128(word), word >> 16 & 31
    if not word & 0x10 and word & _COMPARE_MASK in _OP6_COMPARES:
        dot = "." if word & 0x40 else ""
        return _OP6_COMPARES[word & _COMPARE_MASK] + dot, _vectors(d, a, b)
    unary = word & _UNARY_MASK
    if unary & 0x730 == 0x710:
        return "vrlimi128", f"{_vectors(d, b)}, {immediate}, {word >> 6 & 3}"
    if unary & 0x730 == 0x610:
        pack = f"{immediate >> 2}, {immediate & 3}, {word >> 6 & 3}"
        return "vpkd3d128", f"{_vectors(d, b)}, {pack}"
    if unary == 0x770:
        return "vspltisw128", f"v{d}, {_signed5(immediate)}"
    if unary == 0x7F0:
        return "vupkd3d128", f"{_vectors(d, b)}, {immediate}"
    if unary in _OP6_UNARY:
        return _OP6_UNARY[unary], _vectors(d, b)
    if unary in _OP6_WITH_LANE:
        return _OP6_WITH_LANE[unary], f"{_vectors(d, b)}, {immediate}"
    if unary & 0x630 == 0x210:
        return "vpermwi128", f"{_vectors(d, b)}, {immediate | (word >> 6 & 7) << 5:#x}"
    if word & _BINARY_MASK in _OP6:
        return _OP6[word & _BINARY_MASK], _vectors(d, a, b)
    if word & _BINARY_MASK in _OP6_UNPACK:
        return _OP6_UNPACK[word & _BINARY_MASK], _vectors(d, b)
    return None


def decode_vector(word: int) -> tuple[str, str] | None:
    """(mnemonic, operands) of a word with primary opcode 4, 5 or 6; None if it is not valid."""
    decode = {4: _opcode4, 5: _opcode5, 6: _opcode6}.get(word >> 26)
    return decode(word) if decode else None


def decode_other(word: int) -> tuple[str, str] | None:
    """The valid words of other primary opcodes that capstone leaves undecoded."""
    if word & _FCMPO_MASK == _FCMPO:  # reserved bits clear
        return "fcmpo", f"cr{word >> 23 & 7}, f{word >> 16 & 31}, f{word >> 11 & 31}"
    if word >> 26 == 31 and not word & 1:
        extended, base = word >> 1 & 0x3FF, word >> 16 & 31
        if extended in _OP31:
            return _OP31[extended], _indexed(word, word >> 21 & 31)
        if extended == 1014 and word >> 21 & 31 in (0, 1):
            name = "dcbz128" if word >> 21 & 1 else "dcbz"
            return name, f"{f'r{base}' if base else '0'}, r{word >> 11 & 31}"
    return None


def is_vmx128(word: int) -> bool:
    """Whether the word can only be one of Xenon's own vector instructions."""
    opcode = word >> 26
    if opcode in (5, 6):
        return decode_vector(word) is not None
    return opcode == 4 and (word & 0x10 != 0 or word & 0x33 == 3) and _opcode4(word) is not None


def is_vector(word: int) -> bool:
    """Whether the word works on vector registers: AltiVec, VMX128 and their loads and stores."""
    if word >> 26 in VECTOR_OPCODES:
        return decode_vector(word) is not None
    return word >> 26 == 31 and not word & 1 and word >> 1 & 0x3FF in _OP31


def stored_vector(word: int) -> tuple[int, int, int] | None:
    """(register, rA, rB) of a whole-vector store."""
    if word >> 26 == 31 and word >> 1 & 0x3FF == 231:
        return word >> 21 & 31, word >> 16 & 31, word >> 11 & 31
    if word >> 26 == 4 and word & _INDEXED_MASK == 0x1C3:
        return vd128(word), word >> 16 & 31, word >> 11 & 31
    return None
