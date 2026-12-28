"""Local numeric idioms for a Win32 x86 C++ lift."""


def float_test(mask, condition):
    """Predicate for LAHF then TEST AH,imm8 after COMISS or FCOMI.

    Table order is greater, less, equal, unordered. A direct equality
    must reject unordered values even though the processor sets ZF.
    """
    if not 0 <= mask <= 255 or condition not in ("p", "np", "e", "ne", "z", "nz"):
        return None
    bits = [status & mask for status in (2, 3, 66, 71)]
    if condition in ("p", "np"):
        selected = [value.bit_count() % 2 == 0 for value in bits]
    else:
        selected = [value == 0 for value in bits]
    negate = condition in ("np", "ne", "nz")
    key = sum(1 << index for index, take in enumerate(selected) if take != negate)
    return {
        0: "false", 1: "fx>fy", 2: "fx<fy", 3: "(fx<fy || fx>fy)",
        4: "fx==fy", 5: "fx>=fy", 6: "fx<=fy", 7: "(fx==fx && fy==fy)",
        8: "(fx!=fx || fy!=fy)", 9: "!(fx<=fy)", 10: "!(fx>=fy)",
        11: "fx!=fy", 12: "!(fx<fy || fx>fy)", 13: "!(fx<fy)",
        14: "!(fx>fy)", 15: "true",
    }[key]


def consumes_float_return(following, labels):
    """Detect an ST(0) consumer even after independent pushes on x87."""
    depth = 0
    for ins in following:
        op = ins.mnemonic
        if ins.address in labels or op.startswith(("j", "loop", "ret", "call")):
            return False
        if not op.startswith("f"):
            continue
        if op in ("fldz", "fld1", "fild") or (op == "fld" and "st(" not in ins.op_str):
            depth += 1
            if depth >= 8:
                return False
        elif op in ("fst", "fstp", "fistp", "fmul", "fadd", "fsub", "fdiv"):
            if depth == 0:
                return True
            if op in ("fstp", "fistp"):
                depth -= 1
        elif op in ("fxch", "fcomi", "fucomi", "fcompi", "fucompi", "fld"):
            return ins.op_str == f"st({depth})"
        else:
            return False
    return False


def division(op, width, previous, divisor):
    """Emit both DIV results only for an immediately extended EAX.

    The temporary captures memory and register divisors before writeback.
    The caller excludes alternate incoming edges at DIV.
    """
    if width != 4 or previous is None:
        return None
    if op == "idiv" and previous.mnemonic == "cdq":
        cast = "(int)"
    elif op == "div" and (previous.mnemonic, previous.op_str) in (
        ("xor", "edx, edx"), ("sub", "edx, edx"), ("mov", "edx, 0")
    ):
        cast = ""
    else:
        return None
    return (
        "divisor = " + divisor,
        f"edx = {cast}eax % {cast}divisor",
        f"eax = {cast}eax / {cast}divisor",
    )


def scalar_source(source):
    """Try scalar float locals in the register lifter's C++ dialect.

    Retain bit reinterpretations at integer boundaries. Refuse unrecognized
    XMM uses, including integer arithmetic. Requires exact object verification.
    """
    import re

    xmm = r"xmm[0-7]"
    declaration = re.search(r"^    U (\w+(?:, \w+)*);$", source, re.M)
    if not declaration:
        return None
    names = declaration[1].split(", ")
    floats = [x for x in names if re.fullmatch(xmm, x)]
    integers = [x for x in names if x not in floats]
    if not integers:
        return None
    new = "    U " + ", ".join(integers) + ";"
    if floats:
        new += "\n    float " + ", ".join(floats) + ";"
    prefix = source[:declaration.start()] + new
    body = source[declaration.end():]
    storage = r"(?:\*\(U\*\)\([^()]+\)|g_[0-9a-f]+|[as]\d+|e[a-z]{2})"

    def view(name):
        if name.startswith("*(U*)"):
            return "*(float*)" + name[5:]
        return "*(float*)&" + name

    lines = []
    for line in body.splitlines():
        dest = re.fullmatch(r"    (" + xmm + r") = (.+);", line)
        store = re.fullmatch(r"    (" + storage + ") = (" + xmm + ");", line)
        if dest:
            name, value = dest.groups()
            if value == "*(U*)&fxbits":
                value = "fxbits"
            elif value == "0":
                value = "0.0f"
            elif re.fullmatch(storage, value):
                value = view(value)
            elif value not in floats:
                return None
            line = f"    {name} = {value};"
        elif store:
            line = f"    {view(store[1])} = {store[2]};"
        else:
            if re.search(xmm, re.sub(r"F\(" + xmm + r"\)", "", line)):
                return None
            line = re.sub(r"F\((" + xmm + r")\)", r"\1", line)
            line = re.sub(r"F\((" + storage + r")\)", lambda m: view(m[1]), line)
        lines.append(line)
    result = prefix + "\n".join(lines) + "\n"
    return result if result != source else None
