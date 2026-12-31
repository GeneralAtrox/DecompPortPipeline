"""Single-precision SH-4 register and memory operations for the semantic lifter."""
from __future__ import annotations

from dataclasses import dataclass

from arch.sh_insns import sign_extend


@dataclass(eq=False)
class Value:
    op: str
    args: tuple = ()
    kind: str = "int"


def const(x):
    return Value("const", (x,))


def _read(b, key):
    if key == "r15":
        raise ValueError("unmodelled stack address")
    if key not in b.state:
        b.inputs[key] = b.state[key] = Value("input", (), "float" if str(key).startswith("fr") else "int")
    if key in ("r0", "fr0"):
        b.result_reads.add(b.state[key])
    return b.state[key]


def _decode(b, w, pool, slots):
    n, m, lo, imm = w >> 8 & 15, w >> 4 & 15, w & 15, w & 255
    rn, rm, fn, fm = f"r{n}", f"r{m}", f"fr{n}", f"fr{m}"
    top, op, byte = w >> 12, w & 0xF00F, w >> 8
    s = b.state

    def read(k):
        if k == "pr":
            b.read_pr = True
        return _read(b, k)

    def val(name, *args, kind="int"):
        v = Value(name, args, kind)
        b.values.append(v)
        return v

    def mem(load, base, reg, size, off=0):
        kind = ("int8_t", "int16_t", "int32_t", "float")[size]
        if base == "r15":
            if isinstance(off, Value):
                if off.op != "const":
                    raise ValueError("dynamic stack index")
                offset = sign_extend(off.args[0], 32)
            else:
                offset = off << min(size, 2)
            at = s["sp"] + offset
            if size < 2 or at >= 0 or at % 4 or slots.setdefault(at, kind) != kind:
                raise ValueError("unsupported or aliased stack access")
            slot = f"stack{at}"
            if load:
                s[reg] = read(slot)
                if s[reg].op == "input" and size == 3:
                    s[reg].kind = "float"
            else:
                s[slot] = read(reg)
            return
        addr = read(base)
        if off:
            addr = val("+", addr, off if isinstance(off, Value) else const(off << min(size, 2)))
        if load:
            s[reg] = val("load", addr, kind=kind)
        else:
            val("store", addr, read(reg), kind=kind)
            if off is s.get("r0") and b.last_result == "int":
                b.last_result = "void"  # r0 held the indexed store's displacement

    if w == 9 or w & 0xF0FF == 0x0083:  # PREF is a cache hint in the ordinary memory model.
        return
    if pool is not None:
        s[rn if byte != 0xC7 else "r0"] = const(pool)
    elif top == 14:
        s[rn] = const(sign_extend(imm, 8))
    elif op in (0x6003, 0xF00C):
        s[rn if top == 6 else fn] = read(rm if top == 6 else fm)
    elif byte == 0x7F:
        s["sp"] += sign_extend(imm, 8)
    elif n == 15 and op in (0x300C, 0x3008):
        amount = read(rm)
        if amount.op != "const":
            raise ValueError("dynamic stack adjustment")
        s["sp"] += sign_extend(amount.args[0], 32) * (1 if lo == 12 else -1)
    elif top == 7:
        s[rn] = val("+", read(rn), const(sign_extend(imm, 8)))
    elif top in (1, 5):
        mem(top == 5, rm if top == 5 else rn, rn if top == 5 else rm, 2, lo)
    elif byte in (0x80, 0x81, 0x84, 0x85):
        mem(bool(byte & 4), rm, "r0", byte & 1, lo)
    elif top in (2, 6) and lo <= 2:
        mem(top == 6, rm if top == 6 else rn, rn if top == 6 else rm, lo)
    elif top == 0 and lo in (4, 5, 6, 12, 13, 14):
        mem(lo >= 12, rm if lo >= 12 else rn, rn if lo >= 12 else rm, lo & 3, read("r0"))
    elif w & 0xFF0F in (0x2F06, 0xFF0B) or w == 0x4F22:
        s["sp"] -= 4
        mem(False, "r15", "pr" if w == 0x4F22 else fm if top == 15 else rm, 3 if top == 15 else 2)
    elif w & 0xF0FF in (0x60F6, 0xF0F9) or w == 0x4F26:
        mem(True, "r15", "pr" if w == 0x4F26 else fn if top == 15 else rn, 3 if top == 15 else 2)
        if w == 0x4F26:
            b.restores.append(s["pr"])
        s["sp"] += 4
    elif top == 6 and lo in (4, 5, 6):
        addr = read(rm)
        mem(True, rm, rn, lo - 4)
        if n != m:
            s[rm] = val("+", addr, const(1 << (lo - 4)))
    elif top == 2 and lo in (4, 5, 6):
        original = read(rm)  # Capture the old value even for mov.l Rn,@-Rn.
        s[rn] = val("-", read(rn), const(1 << (lo - 4)))
        val("store", s[rn], original, kind=("int8_t", "int16_t", "int32_t")[lo - 4])
    elif op == 0x300E:
        total = val("addc", read(rn), read(rm), read("T"), kind="uint64_t")
        s[rn], s["T"] = val("low", total), val("carry", total)
    elif op in (0x300C, 0x3008, 0x0007, 0x2009, 0x200A, 0x200B):
        name = {12: "+", 8: "-", 7: "*", 9: "&", 10: "^", 11: "|"}[lo]
        s["macl" if lo == 7 else rn] = val(name, read(rn), read(rm))
    elif op in (0x3005, 0x300D):
        x, y = read(rn), read(rm)
        s["mach"] = val("umulhi" if lo == 5 else "smulhi", x, y)
        s["macl"] = val("*", x, y)
    elif op == 0x000A and m in (0, 1, 2, 5):
        s[rn] = read({0: "mach", 1: "macl", 2: "pr", 5: "fpul"}[m])
    elif w & 0xF0FF == 0x402A:
        s["pr"] = read(rn)
        b.restores.append(s["pr"])
    elif w & 0xF0FF == 0x405A:
        s["fpul"] = read(rn)
    elif op in (0x6007, 0x6008, 0x6009, 0x600B, 0x600C, 0x600D, 0x600E, 0x600F):
        s[rn] = val(("~", "swapb", "swapw", "", "neg", "uint8_t", "uint16_t", "int8_t", "int16_t")[lo-7], read(rm))
    elif op in (0x400C, 0x400D) and read(rm).op != "const":
        s[rn] = val("shad" if lo == 12 else "shld", read(rn), read(rm))
    elif op in (0x400C, 0x400D):
        count = sign_extend(read(rm).args[0], 32)
        if count >= 0:
            s[rn] = val("<<", read(rn), const(count & 31))
        elif count & 31:
            s[rn] = val("sar" if lo == 12 else ">>", read(rn), const(-count & 31))
        else:
            s[rn] = val("sar", read(rn), const(31)) if lo == 12 else const(0)
    elif top == 4 and imm in (0, 1, 8, 9, 24, 25, 32, 33, 40, 41):
        x = read(rn)
        count = {0: 1, 8: 2, 24: 8, 32: 1, 40: 16}[imm & ~1]
        if count == 1:
            s["T"] = val("bit", x, const(0 if lo & 1 else 31))
        s[rn] = val("sar" if imm == 33 else ">>" if lo & 1 else "<<", x, const(count))
    elif top == 3 and lo in (0, 2, 3, 6, 7):
        s["T"] = val({0: "==", 2: "u>=", 3: ">=", 6: "u>", 7: ">"}[lo], read(rn), read(rm))
    elif op in (0x200C, 0x2008):
        s["T"] = val("str" if lo == 12 else "zero_and", read(rn), read(rm))
    elif top == 4 and imm in (0x11, 0x15, 0x10):
        if imm == 16:
            s[rn] = val("-", read(rn), const(1))
        s["T"] = val({17: ">=", 21: ">", 16: "=="}[imm], read(rn), const(0))
    elif byte == 0x88:
        s["T"] = val("==", read("r0"), const(sign_extend(imm, 8)))
    elif byte in range(0xC8, 0xCC):
        s["T" if byte == 200 else "r0"] = val(("zero_and", "&", "^", "|")[byte-200], read("r0"), const(imm))
    elif w & 0xF0FF == 0x0029:
        s[rn] = read("T")
    elif w in (8, 24):
        s["T"] = const(w >> 4)
    elif top == 15 and lo <= 5:
        s[fn if lo < 4 else "T"] = val(("f+", "f-", "f*", "f/", "==", ">")[lo],
                                      read(fn), read(fm), kind="float" if lo < 4 else "int")
    elif top == 15 and 6 <= lo <= 11:
        load = lo in (6, 8, 9)
        if lo == 11:
            s[rn] = val("-", read(rn), const(4))
        mem(load, rm if load else rn, fn if load else fm, 3, read("r0") if lo < 8 else 0)
        if lo == 9:
            s[rm] = val("+", read(rm), const(4))
    elif op == 0xF00E:
        s[fn] = val("fmac", read("fr0"), read(fm), read(fn), kind="float")
    elif w & 0xF1FF == 0xF0FD:
        angle = val("angle", read("fpul"), kind="float")
        s[fn] = val("sin", angle, kind="float")
        s[f"fr{n+1}"] = val("cos", angle, kind="float")
    elif w & 0xF0FF in (0xF06D, 0xF07D):
        s[fn] = val("fsqrt" if m == 6 else "fsrra", read(fn), kind="float")
    elif op == 0xF00D and m in (0, 1, 2, 3, 4, 5, 8, 9):
        if m >= 8:
            s[fn] = Value("const", (float(m-8),), "float")
        elif m in (1, 3):
            s["fpul"] = val("bits" if m == 1 else "trunc", read(fn))
        else:
            s[fn] = val({0: "asfloat", 2: "float", 4: "neg", 5: "fabs"}[m],
                        read("fpul" if m < 4 else fn), kind="float")
    else:
        raise ValueError
    if "r15" in s:
        raise ValueError("untracked stack pointer write")
