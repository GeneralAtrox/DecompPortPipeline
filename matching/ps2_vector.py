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
        if word >> 21 == 0x241 and not word & 2047 and rt:
            self.scalars[rt] = self.lane(fs, 0)
            self.pointers.pop(rt, None)
            return
        if word >> 21 == 0x245 and not word & 2047 and fs and rt in self.scalars:
            self.vectors[fs] = [self.scalars[rt], None, None, None]
            return
        if word & 0xff80ffff == 0x4a0003bd:
            if self.pending_q is not None:
                raise UnsupportedVector("outstanding Q")
            self.q = None
            self.pending_q = self.assign(f"__sqrt({self.lane(rt, word >> 21 & 3)}, 0.0f)")
            return
        if word == 0x4a0003bf and self.pending_q is not None:
            self.q, self.pending_q = self.pending_q, None
            return
        if word & 0xfffff83f == 0x4b000020 and self.q is not None:
            dest = word >> 6 & 31
            if not dest:
                raise UnsupportedVector("write to vf0")
            self.vectors.setdefault(dest, [None] * 4)[0] = self.assign("0.0f + " + self.q)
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
            elif op == "addiu" and d[2] in self.pointers and d[1]:
                arg, offset = self.pointers[d[2]]
                self.pointers[d[1]] = arg, offset + d[3]
                self.scalars.pop(d[1], None)
            elif op == "mfc1" and 44 <= d[2] < 52 and d[1]:
                self.floats.add(d[2] - 44)
                self.scalars[d[1]] = f"f{d[2] - 44}"
                self.pointers.pop(d[1], None)
            elif op == "mtc1" and d[2] == 32 and d[1] in self.scalars:
                self.result = self.scalars[d[1]]
            else:
                raise UnsupportedVector(op)
        if self.pending_q is not None or not self.args:
            raise UnsupportedVector("incomplete leaf")
        args = [f"float *a{n}" for n in range(max(self.args) - 3)]
        args.extend(f"float f{n}" for n in range(max(self.floats, default=-1) + 1))
        ret = "float" if self.result else "void"
        body = self.lines + ([f"  return {self.result};"] if self.result else [])
        return "\n".join([f"{ret} me_X({', '.join(args)}) {{", *body, "}", ""])
