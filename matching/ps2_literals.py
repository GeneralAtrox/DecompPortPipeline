"""Preserve finite single-precision constants in generated CodeWarrior source."""
import re
import struct


def float_literal(bits):
    """Try increasing decimal precision, skipping candidates beyond binary32."""
    if not 0 <= bits <= 0xffffffff or bits & 0x7f800000 == 0x7f800000:
        raise ValueError("not a finite binary32 encoding")
    raw = struct.pack("<I", bits)
    value, = struct.unpack("<f", raw)
    for precision in range(1, 10):
        spelling = f"{value:.{precision}g}"
        try:
            candidate = struct.pack("<f", float(spelling))
        except OverflowError:
            continue
        if candidate == raw:
            if "." not in spelling and "e" not in spelling:
                spelling += ".0"
            return spelling + "f"
    raise ValueError("no binary32 round trip")


def stored_return(text, code):
    """Try a result only if the last constant store uses v0 before restoration."""
    tail = re.search(r"^  [at]\d+->m[0-9a-f]+ = (-?\d+);\n}\s*\Z", text, re.M)
    if not tail or "void me_X(" not in text or re.search(r"\breturn\b", text):
        return
    if len(code) < 4 or code[-2] != ("jr", 31):
        return
    end = len(code)-2
    while end and code[end-1][0] in ("lq", "ld", "lwc1", "nop"):
        op = code[end-1]
        if op[0] != "nop" and (op[2] != 29 or op[1] == 2):
            return
        end -= 1
    if (end < 2 or code[end-2] != ("addiu", 2, 0, int(tail[1]))
            or code[end-1][:2] != ("sw", 2) or code[end-1][2] == 29):
        return
    if code[-1] != ("nop",) and code[-1][:3] != ("addiu", 29, 29):
        return
    yield text[:tail.end(1)+1].replace("void me_X(", "int me_X(") + f"\n  return {tail[1]};\n}}\n"
