"""Scalar C++ candidates for straight-line R5900 VU0 macro-mode functions.

Only the data result is modelled. VU status flags, exceptional floating-point
values and timing are outside this candidate generator. Require an independent
object match before accepting a result.
"""


class UnsupportedVector(ValueError):
    pass


def lane_ops(word):
    """Return the destination, write mask, sources, operation and broadcast."""
    if word >> 25 != 0x25:
        raise UnsupportedVector("not vector arithmetic")
    fn = word & 63
    broadcast = None
    if fn < 4:
        op, broadcast = "+", fn
    elif fn < 8:
        op, broadcast = "-", fn - 4
    elif 24 <= fn <= 27:
        op, broadcast = "*", fn - 24
    else:
        op = {40: "+", 42: "*", 43: "max", 44: "-", 47: "min"}.get(fn)
    if not op:
        raise UnsupportedVector("vector opcode")
    return (word >> 6 & 31, word >> 21 & 15, word >> 11 & 31, word >> 16 & 31, op, broadcast)


class VectorLeaf:
    def __init__(self):
        self.lines = []
        self.vectors = {0: ["0.0f", "0.0f", "0.0f", "1.0f"]}
        self.pointers = {j: (j, 0) for j in range(4, 12)}
        self.scalars = {}
        self.args = set()
        self.floats = set()
        self.result = None
        self.pending_q = self.q = None
        self.acc = None
        self.fpr = {}
        self.forwarded = set()
        self.immediate = {}
        self.frame = {}
        self.depth = 0
        self.globals = set()

    def assign(self, expr):
        var = f"v{len(self.lines)}"
        self.lines.append(f"  float {var} = {expr};")
        return var

    def lane(self, reg, index):
        value = self.vectors.get(reg, [None] * 4)[index]
        if value is None:
            raise UnsupportedVector("uninitialized vector lane")
        return value

    def memory(self, op, reg, base, displacement):
        if base not in self.pointers:
            raise UnsupportedVector("unknown pointer")
        arg, offset = self.pointers[base]
        offset += displacement
        if offset % 16:
            raise UnsupportedVector("unaligned vector offset")
        if arg == 29:
            if not reg or not -self.depth <= offset <= -16:
                raise UnsupportedVector("invalid local vector")
            if op == "lqc2":
                self.vectors[reg] = [self.frame.get(offset + 4 * j) for j in range(4)]
            else:
                for j in range(4):
                    self.frame[offset + 4 * j] = self.lane(reg, j)
            return
        if arg is None:
            if not reg or op != "lqc2" or not 0 < offset <= 0xfffffff0:
                raise UnsupportedVector("invalid global vector")
            name = f"D_{offset:x}"
            self.globals.add(name)
            self.vectors[reg] = [self.assign(f"{name}[{j}]") for j in range(4)]
            return
        self.args.add(arg)
        cells = [f"a{arg - 4}[{offset // 4 + j}]" for j in range(4)]
        if op == "lqc2":
            if not reg:
                raise UnsupportedVector("load into vf0")
            self.vectors[reg] = [self.assign(c) for c in cells]
        else:
            for j, cell in enumerate(cells):
                self.lines.append(f"  {cell} = {self.lane(reg, j)};")

    def cop2(self, word):
        rt, fs = word >> 16 & 31, word >> 11 & 31
        if word == 0x4a0002ff:  # VNOP never makes a pending Q available.
            return
        if word >> 21 == 0x241 and not word & 2047 and rt:
            if rt == 29:
                raise UnsupportedVector("stack pivot")
            self.scalars[rt] = self.lane(fs, 0)
            self.pointers.pop(rt, None)
            self.immediate.pop(rt, None)
            return
        if word >> 21 == 0x245 and not word & 2047 and fs and rt in self.scalars:
            self.vectors[fs] = [self.scalars[rt], None, None, None]
            self.forwarded.add(self.scalars[rt])
            return
        if word >> 25 == 0x25 and word & 2047 in (0x3bc, 0x3bd):
            if self.pending_q is not None:
                raise UnsupportedVector("outstanding Q")
            self.q = None
            operand = self.lane(rt, word >> 23 & 3)
            if word & 2047 == 0x3bc:
                numerator = self.lane(fs, word >> 21 & 3)
                self.pending_q = self.assign(f"{numerator} / {operand}")
            else:
                if fs:
                    raise UnsupportedVector("invalid square root")
                self.pending_q = self.assign(f"__sqrt({operand}, 0.0f)")
            return
        if word == 0x4a0003bf and self.pending_q is not None:
            self.q, self.pending_q = self.pending_q, None
            return
        if word >> 25 == 0x25 and word & 63 in (0x1c, 0x20):
            dest, mask = word >> 6 & 31, word >> 21 & 15
            if not dest or not mask or rt or self.q is None:
                raise UnsupportedVector("invalid Q arithmetic")
            op = "*" if word & 63 == 0x1c else "+"
            values = self.vectors.get(dest, [None] * 4).copy()
            for j in range(4):
                if mask & (8 >> j):
                    values[j] = self.assign(f"{self.lane(fs, j)} {op} {self.q}")
            self.vectors[dest] = values
            return
        if word >> 21 == 0x25e and (word & 2047 == 0x2fe or word & 63 == 0x2e):
            # VOPMULA and VOPMSUB rotate the input components in the same
            # direction. The latter typically reverses the register order.
            products = [f"{self.lane(fs, a)} * {self.lane(rt, b)}"
                        for a, b in ((1, 2), (2, 0), (0, 1))]
            if word & 2047 == 0x2fe:
                self.acc = [self.assign(x) for x in products]
            else:
                dest = word >> 6 & 31
                if not dest or self.acc is None:
                    raise UnsupportedVector("missing vector accumulator")
                values = self.vectors.get(dest, [None] * 4).copy()
                for j, product in enumerate(products):
                    values[j] = self.assign(f"{self.acc[j]} - {product}")
                self.vectors[dest] = values
            return
        dest, mask, left, right, op, broadcast = lane_ops(word)
        if not dest or not mask:
            raise UnsupportedVector("empty vector write")
        values = self.vectors.get(dest, [None] * 4).copy()
        for lane in range(4):
            if not mask & (8 >> lane):
                continue
            a = self.lane(left, lane)
            b = self.lane(right, lane if broadcast is None else broadcast)
            if op in ("min", "max"):
                test = "<" if op == "min" else ">"
                values[lane] = self.assign(f"{a} {test} {b} ? {a} : {b}")
            else:
                values[lane] = self.assign(f"{a} {op} {b}")
        self.vectors[dest] = values

    def floating(self, reg):
        if reg in self.fpr:
            return self.fpr[reg]
        if 44 <= reg < 52:
            self.floats.add(reg - 44)
            return f"f{reg - 44}"
        raise UnsupportedVector("undefined scalar float")

    def transfer(self, d):
        op, dst, src = d[:3]
        if op == "mtc1":
            if dst in self.scalars:
                value = self.scalars[dst]
            elif dst == 0:
                value = "0.0f"
            elif dst in self.immediate:
                import math
                import struct

                bits = self.immediate[dst]
                number, = struct.unpack("<f", struct.pack("<I", bits))
                if not math.isfinite(number):
                    raise UnsupportedVector("nonfinite float bits")
                value = f"{number!r}f"
            else:
                raise UnsupportedVector("unknown scalar bits")
            self.fpr[src] = value
        elif op == "mfc1" and dst and dst != 29:
            self.scalars[dst] = self.floating(src)
            self.pointers.pop(dst, None)
            self.immediate.pop(dst, None)
        elif op in ("add.s", "mul.s", "sub.s"):
            left, right = self.floating(src), self.floating(d[3])
            symbol = {"add.s": "+", "mul.s": "*", "sub.s": "-"}[op]
            self.fpr[dst] = self.assign(f"{left} {symbol} {right}")
        elif op in ("swc1", "lwc1") and src in self.pointers:
            arg, base = self.pointers[src]
            off = base + d[3]
            if arg != 29 or off % 4 or not -self.depth <= off < 0:
                raise UnsupportedVector("invalid scalar frame access")
            if op == "swc1":
                self.frame[off] = self.floating(dst)
            elif off in self.frame:
                self.fpr[dst] = self.frame[off]
            else:
                raise UnsupportedVector("undefined scalar frame slot")
        else:
            raise UnsupportedVector(op)

    def emit(self, decoded):
        if len(decoded) < 2 or decoded[-2] != ("jr", 31):
            raise UnsupportedVector("missing return or delay slot")
        for d in [*decoded[:-2], decoded[-1]]:
            op = d[0]
            if op == "nop":
                continue
            if op in ("lqc2", "sqc2"):
                self.memory(*d)
            elif op == "cop2":
                self.cop2(d[1])
            elif op == "lui" and d[1] not in (0, 29):
                value = (d[2] & 0xffff) << 16
                self.immediate[d[1]] = value
                self.pointers[d[1]] = None, value
                self.scalars.pop(d[1], None)
            elif op == "addiu" and d[1] == d[2] == 29:
                if self.depth == 0 and -65536 <= d[3] < 0 and d[3] % 16 == 0:
                    self.depth = -d[3]
                    self.frame.clear()
                    self.pointers[29] = 29, d[3]
                elif self.depth and d[3] == self.depth:
                    self.depth = 0
                    self.pointers = {r: x for r, x in self.pointers.items() if x[0] != 29}
                else:
                    raise UnsupportedVector("unbalanced vector frame")
            elif op == "addiu" and d[2] in self.pointers and d[1]:
                if d[1] == 29:
                    raise UnsupportedVector("stack pivot")
                arg, offset = self.pointers[d[2]]
                self.pointers[d[1]] = arg, offset + d[3]
                self.scalars.pop(d[1], None)
                self.immediate.pop(d[1], None)
            elif op in ("mtc1", "mfc1", "swc1", "lwc1", "mul.s", "sub.s", "add.s"):
                self.transfer(d)
            else:
                raise UnsupportedVector(op)
        self.result = self.fpr.get(32)
        if (self.result in self.forwarded and not self.result.startswith(("v", "f"))
                and any(d[0] == "sqc2" for d in decoded)):
            # An immediate copied through F0 into a vector is scratch data.
            self.result = None
        if self.depth or self.pending_q is not None or not (self.args or self.globals):
            raise UnsupportedVector("incomplete leaf")
        args = [f"float *a{n}" for n in range(max(self.args, default=3) - 3)]
        args.extend(f"float f{n}" for n in range(max(self.floats, default=-1) + 1))
        ret = "float" if self.result else "void"
        body = self.lines + ([f"  return {self.result};"] if self.result else [])
        declarations = [f"extern float {name}[];" for name in sorted(self.globals)]
        return "\n".join([*declarations, f"{ret} me_X({', '.join(args)}) {{", *body, "}", ""])
