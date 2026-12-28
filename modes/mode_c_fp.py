"""Shared binary32/binary64 operations and the Win32 x87 and scalar SSE machines.

Arithmetic uses binary64 intermediates (MSVC 53-bit precision). Single instructions round
at their destination. Raw loads and copies never pass through host NaN conversion.
"""
from __future__ import annotations

import math
import struct
from dataclasses import dataclass

import capstone as cs

from modes.mode_c_oracle import OracleError

SSE = set("addss subss mulss divss sqrtss comiss ucomiss cvtss2si cvttss2si cvtsi2ss xorps movss".split())
COMPARE = set("fcom fcomp fcompp fucom fucomp fucompp fcomi fcompi fucomi fucompi".split())
X87 = (COMPARE | set("fld1 fldz fld fst fstp fxch fild fistp fchs fabs fsqrt fnstsw wait".split())
       | {"f" + op + pop for op in ("add", "sub", "subr", "mul", "div", "divr") for pop in ("", "p")})


def real(bits, size=4):
    return struct.unpack("<f" if size == 4 else "<d", bits.to_bytes(size, "little"))[0]


def encode(x, size=4):
    try:
        return int.from_bytes(struct.pack("<f" if size == 4 else "<d", x), "little")
    except OverflowError:
        return encode(math.copysign(math.inf, x), size)


def integer(x, bits=32, *, truncate=False, saturate=False):
    limit = 1 << (bits-1)
    if math.isfinite(x):
        n = math.trunc(x) if truncate else round(x)
        if -limit <= n < limit:
            return n & (2*limit-1)
    return limit-1 if saturate and x > 0 else limit


def arithmetic(op, a, b=0.0):
    # Masked invalid operations produce the x86 indefinite quiet NaN.
    if math.isnan(a):
        return a + 0.0
    if math.isnan(b):
        return b + 0.0
    if op == "sqrt":
        return math.sqrt(a) if a >= 0 else -math.nan
    if op == "div" and not b:
        if not a:
            return -math.nan
        return math.copysign(math.inf, a * math.copysign(1, b))
    if op == "add":
        result = a+b
    elif op == "sub":
        result = a-b
    elif op == "mul":
        result = a*b
    elif op == "div":
        result = a/b
    else:
        raise OracleError(f"unsupported arithmetic {op}")
    return -math.nan if math.isnan(result) else result


def comparison(a, b):
    # ZF/PF/CF in AH and C3/C2/C0 in the high status byte occupy the same positions.
    return 0x45 if math.isnan(a) or math.isnan(b) else 1 if a < b else 0x40 if a == b else 0


def condition(flags, ah, *, sahf=False):
    z, p, c = bool(ah & 64), bool(ah & 4), bool(ah & 1)
    flags.clear()
    flags.update(je=z, jne=not z, jp=p, jnp=not p, jb=c, jae=not c, ja=not (z or c), jbe=z or c)
    if not sahf:  # FCOMI and COMISS clear OF and SF. SAHF leaves OF untouched.
        flags.update(jl=False, jge=True, jg=not z, jle=z)


def scalar(op, args, read, write, flags):
    dst, src = args
    if op == "movss":
        result = read(src)
    elif op == "xorps":
        result = 0 if src.type == cs.CS_OP_REG and dst.reg == src.reg else read(dst) ^ read(src)
    elif op == "cvtsi2ss":
        result = encode((read(src) ^ 0x80000000) - 0x80000000)
    elif op in ("cvttss2si", "cvtss2si"):
        result = integer(real(read(src)), truncate=op == "cvttss2si")
    elif op in ("comiss", "ucomiss"):
        condition(flags, comparison(real(read(dst)), real(read(src))))
        return
    elif op == "sqrtss":
        result = encode(arithmetic("sqrt", real(read(src))))
    else:
        result = encode(arithmetic(op[:-2], real(read(dst)), real(read(src))))
    write(dst, result)


@dataclass(frozen=True)
class Value:
    bits: int
    size: int

    def number(self):
        return self.bits if not self.size else real(self.bits, self.size)

    def as_bits(self, size):
        return self.bits if self.size == size else encode(self.number(), size)


class X87Stack:
    def __init__(self):
        self.stack = []
        self.status = 0

    def push(self, value):
        if len(self.stack) == 8:
            raise OracleError("x87 overflow")
        self.stack.insert(0, value)

    def index(self, operand=None):
        index = 0 if operand is None else operand.reg - cs.x86.X86_REG_ST0
        if not 0 <= index < len(self.stack):
            raise OracleError(f"unknown st({index})")
        return index

    def step(self, op, args, read, write, flags):
        def load(a):
            if a.type == cs.CS_OP_REG:
                return self.stack[self.index(a)]
            if a.type != cs.CS_OP_MEM or a.size not in (4, 8):
                raise OracleError("unsupported x87 precision")
            return Value(read(a), a.size)

        s = self.stack
        if op == "wait":
            return
        if op == "fnstsw":
            write(args[0], self.status | ((-len(s) & 7) << 11))
            return
        if op in ("fld1", "fldz", "fld", "fild"):
            if op == "fld":
                value = load(args[0])
            elif op == "fild":
                sign = 1 << (args[0].size * 8 - 1)
                value = Value((read(args[0]) ^ sign) - sign, 0)
            else:
                value = Value(encode(float(op == "fld1"), 8), 8)
            self.push(value)
            return

        top = s[self.index()]
        if op in ("fst", "fstp", "fistp"):
            a = args[0]
            if op == "fistp":
                write(a, integer(top.number(), a.size*8))
            elif a.type == cs.CS_OP_REG:
                s[self.index(a)] = top
            elif a.size in (4, 8):
                write(a, top.as_bits(a.size))
            else:
                raise OracleError("unsupported x87 precision")
        elif op == "fxch":
            i = self.index(args[-1])
            s[0], s[i] = s[i], top
        elif op in ("fchs", "fabs"):
            if not top.size and top.bits:
                s[0] = Value(-top.bits if op == "fchs" else abs(top.bits), 0)
                return
            size = top.size or 8
            sign = 1 << (8*size-1)
            raw = top.as_bits(size)
            s[0] = Value(raw ^ sign if op == "fchs" else raw & ~sign, size)
        elif op == "fsqrt":
            s[0] = Value(encode(arithmetic("sqrt", top.number()), 8), 8)
        elif op in COMPARE:
            if op.endswith("pp") and len(s) < 2:
                raise OracleError("x87 comparison underflow")
            other = s[1] if op.endswith("pp") else load(args[-1])
            ah = comparison(top.number(), other.number())
            if op.endswith("i"):
                condition(flags, ah)
            else:
                self.status = ah << 8
            del s[:op.count("p")]
            return
        else:
            # Capstone omits the implicit ST(0) operand on D8 and DE forms.
            dest = op.endswith("p") or len(args) == 2
            i = self.index(args[0]) if dest else 0
            a, b = s[i], top if dest else load(args[0])
            kind = op[1:].removesuffix("p")
            if kind.endswith("r"):
                a, b = b, a
            result = arithmetic(kind.removesuffix("r"), float(a.number()), float(b.number()))
            s[i] = Value(encode(result, 8), 8)
        if op.endswith("p"):
            s.pop(0)
