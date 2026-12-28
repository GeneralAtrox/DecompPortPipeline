"""Infer single-bit VC71 fields from masked reads and XOR updates.

A byte load need not imply byte-sized field storage. The final comparison
must include the complete function, including the store width and return.
"""


def _member(i, operand):
    if (operand.type != 3 or operand.mem.segment or operand.mem.index
            or i.reg_name(operand.mem.base) != "ecx"
            or not 0 <= operand.mem.disp <= 0x100000):
        return None
    return operand.mem.disp


def _layout(s):
    if not 3 <= len(s) <= 10 or s[-1].mnemonic != "ret":
        return
    masks = [i for i in s if i.mnemonic == "and" and i.operands[1].type == 2]
    if len(masks) != 1:
        return
    mask = masks[0].operands[1].imm
    if not 0 < mask <= 0x80000000 or mask & (mask-1):
        return
    members = [(off, op.size) for i in s for op in i.operands
               if (off := _member(i, op)) is not None]
    if s[-1].op_str == "4":
        store = s[-2]
        if store.mnemonic != "xor" or len(members) != 2 or s[-3] != masks[0]:
            return
        dst = store.operands[0]
        off = _member(store, dst)
        if off is None or members[0][0] != off or mask >= 1 << (dst.size * 8):
            return
        return off, mask.bit_length()-1, dst.size, "write"
    if s[-1].operands or len(members) != 1 or s[-2] != masks[0] or mask != 1:
        return
    ops = [i.mnemonic for i in s[:-2]]
    if ops[:1] == ["xor"] and s[0].op_str == "eax, eax":
        ops = ops[1:]
    if ops and ops[-1] == "not":
        ops = ops[:-1]
        kind = "invert"
    else:
        kind = "read"
    if ops not in (["mov"], ["mov", "shr"]):
        return
    shift = 0
    if len(ops) == 2:
        arg = next(i for i in s if i.mnemonic == "shr").operands[1]
        if arg.type != 2:
            return
        shift = arg.imm
    off, width = members[0]
    if 0 <= shift < width*8:
        return off, shift, width, kind


def bit_fields(s):
    """Yield source alternatives for the same observed field position."""
    layout = _layout(s)
    if not layout:
        return
    off, shift, width, kind = layout
    for size, storage in ((2, "unsigned short"), (1, "unsigned char"), (4, "unsigned")):
        if width > size or (kind == "write" and size != width):
            continue
        pad = f"    char pad[{off}];\n" if off else ""
        low = f"low:{shift}, " if shift else ""
        for typ in ("bool", "int", "unsigned char"):
            if kind == "write":
                signature, body = f"void run({typ} value)", "flag = value;"
            else:
                signature = f"{typ} run()"
                body = "return !flag;" if kind == "invert" else "return flag;"
            source = (f"#pragma pack(push, 1)\nstruct Self {{\n{pad}"
                      f"    {storage} {low}flag:1;\n    {signature};\n}};\n#pragma pack(pop)\n"
                      f"{signature.replace('run(', 'Self::run(')} {{ {body} }}\n")
            yield "bit_" + kind, source, {}, {}, ()
