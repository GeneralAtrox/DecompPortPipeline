"""Bounded MIPS32 and R5900 scalar interpreter. EE scalar writes preserve the high
64 bits of a GPR. Only quadword loads replace them. Addresses and ABI words are 32-bit.
COP1 uses binary32 arithmetic with truncating EE integer conversion.
"""
from __future__ import annotations

from arch.mips import jump_target
from modes.mode_c.blocks import Step, blocks_of
from modes.mode_c.fp import arithmetic, encode, integer, real
from modes.mode_c.oracle import OracleError
from modes.mode_c.x86 import EXIT, MASK, SP, Frame

SAVED = (*range(16, 24), 28, 29, 30, 31)
WIDE = {30: 16, 31: 16, 55: 8, 63: 8}
MASK64 = (1 << 64) - 1
WIDTH = {**WIDE, 32: 1, 33: 2, 35: 4, 36: 1, 37: 2, 40: 1, 41: 2, 43: 4, 49: 4, 57: 4}
STORES = frozenset({31, 40, 41, 43, 57, 63})  # sq, sb, sh, sw, swc1, sd


def signed(x, bits=32):
    sign = 1 << (bits - 1)
    return ((x & (2*sign-1)) ^ sign) - sign


def locations(abi, count, floats):
    """(bank, index or byte offset) of each scalar word. O32 reserves four home slots."""
    if abi not in ("o32", "eabi32", "r5900"):
        raise OracleError(f"unsupported MIPS ABI {abi}")
    gpr, fpr, stack = 4, 12, 0
    for i in range(count):
        if abi == "o32":
            if i < 2 and all(j in floats for j in range(i+1)):
                yield "f", 12 + 2*i
            else:
                yield ("r", 4+i) if i < 4 else ("stack", 4*i)
        elif i in floats and fpr < 20:
            yield "f", fpr
            fpr += 1
        elif i not in floats and gpr < 12:
            yield "r", gpr
            gpr += 1
        else:
            yield "stack", stack
            stack += 4


def linked_mips(code, va, sites, names, gp):
    """Apply the loader's normalized REL/RELA addends, including paired HI16/LO16 carry."""
    data, used = bytearray(code), set()
    for s in sites:
        at = s.offset
        if at % 4 or at in used or not 0 <= at <= len(data)-4 or s.target_name not in names:
            raise OracleError(f"invalid/unresolved {s.kind} {s.target_name} at +{at:#x}")
        used.add(at)
        target = (names[s.target_name] + s.addend) & MASK
        word = int.from_bytes(data[at:at+4], "little")
        op, upper = word >> 26, word & 0xFFFF0000
        if s.kind == "R_MIPS_26" and op in (2, 3):
            if target % 4 or (target ^ (va + at + 4)) >> 28:
                raise OracleError("unreachable MIPS jump relocation")
            word = (word & 0xFC000000) | ((target >> 2) & 0x03FFFFFF)
        elif s.kind == "R_MIPS_HI16" and op == 15:
            word = upper | (((target + 0x8000) >> 16) & 0xFFFF)
        elif s.kind == "R_MIPS_LO16" and (op == 9 or op in WIDTH):
            word = upper | (target & 0xFFFF)
        elif s.kind == "R_MIPS_GPREL16" and (op == 9 or op in WIDTH) and word >> 21 & 31 == 28:
            if not -32768 <= target-gp <= 32767:
                raise OracleError("GP displacement out of range")
            word = upper | ((target-gp) & 0xFFFF)
        elif s.kind == "R_MIPS_32":
            word = target
        else:
            raise OracleError(f"unsupported {s.kind} at +{at:#x}")
        data[at:at+4] = word.to_bytes(4, "little")
    return bytes(data)


def fields(word):
    return (word >> 26, word >> 21 & 31, word >> 16 & 31, word >> 11 & 31,
            word >> 6 & 31, word & 63, word & 65535)


def ee_instruction(word):
    """Strict fallback for instruction holes in Zword's MIPS32 decoder."""
    op, rs, rt, rd, sh, fun, imm = fields(word)
    if op in WIDE:
        name = {30: "lq", 31: "sq", 55: "ld", 63: "sd"}[op]
        return f"{name} ${rt}, {signed(imm, 16)}(${rs})"
    if op == 0 and not sh and fun in (45, 47):
        return f"{'daddu' if fun == 45 else 'dsubu'} ${rd}, ${rs}, ${rt}"
    if op == 17 and rs == 16 and not sh and fun in (52, 54):
        return f"{'c.lt.s' if fun == 52 else 'c.le.s'} $f{rd}, $f{rt}"
    if op == 17 and rs == 16 and not rd and fun == 4:
        return f"sqrt.s $f{sh}, $f{rt}"
    return None


def supported(word, ee=False):
    op, rs, rt, rd, sh, fun, imm = fields(word)
    if ee and ee_instruction(word):
        return True
    if op == 0:
        return (word == 0x03E00008 or rs == 0 and fun in (0, 2, 3)
                or sh == 0 and fun in (33, 35, 36, 37, 38, 39, 42, 43))
    if op == 17:
        if rs == 16:
            return (fun in (0, 1, 2, 3) or not rt and fun in (4, 5, 6, 7, 13, 36)
                    or not sh and fun in (50, 60, 62))
        return (rs in (0, 4) and word & 2047 == 0 or rs == 8 and rt in (0, 1)
                or rs == 20 and not rt and fun == 32)
    return (op == 1 and rt in (0, 1) or op in WIDTH and op not in WIDE or op in (2, 3, 4, 5, 9, 10, 11, 12, 13, 14)
            or op in (6, 7) and not rt or op == 15 and not rs)


def cop1(get, f, fmt, ft, fs, fd, fun, ee, condition):
    if fmt == 4:
        f[fs] = get(ft) & MASK
        return condition
    src = get(ft if ee and fun == 4 and not fs else fs, "f")
    if fmt == 20:
        f[fd] = encode(signed(src))
    elif fun in (5, 6, 7):
        f[fd] = {5: src & 0x7fffffff, 6: src, 7: src ^ 0x80000000}[fun]
    elif fun in (13, 36):
        f[fd] = integer(real(src), truncate=ee or fun == 13, saturate=ee)
    elif fun == 4:
        f[fd] = encode(arithmetic("sqrt", real(src)))
    else:
        a, b = real(src), real(get(ft, "f"))
        if fun == 50:
            return a == b
        if fun in (52, 60):
            return a < b
        if fun in (54, 62):
            return a <= b
        f[fd] = encode(arithmetic(("add", "sub", "mul", "div")[fun], a, b))
    return condition


class Mips:
    def __init__(self, rows, *, ee=False):
        self.ee, self.words, self.transfers = ee, {}, {}
        steps, slots = [], {}
        for pc, raw, text in rows:
            w = int.from_bytes(raw, "little")
            op, rs, rt, _, sh, fun, imm = fields(w)
            if pc % 4 or len(raw) != 4 or not supported(w, ee):
                raise OracleError(f"unsupported MIPS at {pc:#x}: {text} ({w:#010x})")
            self.words[pc] = w
            # The slot belongs to the predecessor. Its outgoing edges are the transfer's.
            step = slots.get(pc, Step(pc))
            steps.append(step)
            if op in range(1, 8) or w == 0x03E00008 or op == 17 and rs == 8:
                if pc in slots:
                    raise OracleError("transfer in delay slot")
                target = jump_target(w, pc) if op in (2, 3) else pc + 4 + 4*signed(imm, 16)
                self.transfers[pc] = target
                targets = () if op in (0, 3) else (target,)
                falls = op not in (0, 2) and not (op == 4 and rs == rt)
                slots[pc+4] = Step(pc+4, targets, falls)
        if slots.keys() - self.words.keys():
            raise OracleError("missing delay slot")
        tail_slots = {pc + 4 for pc, w in self.words.items() if (w >> 26) == 2}
        for s in steps:
            for t in s.targets:
                if t in slots or (t not in self.words and s.at not in tail_slots):
                    raise OracleError("branch outside slice or into delay slot")
        steps = [Step(s.at, tuple(t for t in s.targets if t in self.words), s.falls) for s in steps]
        self.blocks = blocks_of(steps)
        self.store_sites = frozenset(pc for pc in self.blocks if self.words[pc] >> 26 in STORES)

    def run(self, m: Frame):
        spec, ee, condition = m.spec, self.ee, None
        mask = MASK64 if ee else MASK
        bits = mask.bit_length()
        saved = {i: EXIT+i for i in SAVED}
        saved.update({28: spec.gp, 29: SP, 31: EXIT})
        # Distinct nonzero sentinels catch partial restores and swapped spill lanes.
        quad = {0, *saved}
        if ee:
            for i in (*range(16, 24), 30):
                for lane in (1, 2, 3):
                    saved[i] |= (0xA5000000 + 256*lane + i) << (32*lane)
        fsaved = {i: EXIT+64+i for i in range(20, 32)}
        r, f = {0: 0, **saved}, fsaved.copy()
        banks = {"r": r, "f": f}
        m.stack_end = SP + (16 if spec.abi == "o32" else 0)
        for (bank, index), arg in zip(locations(spec.abi, len(m.args), spec.floats), m.args):
            if bank == "stack":
                m.stack_end = SP + index + 4
                m.write(SP + index, arg)
            else:
                banks[bank][index] = signed(arg) & mask if bank == "r" else arg

        def get(i, bank="r"):
            if i not in banks[bank]:
                raise OracleError(f"unknown {bank}{i} at {pc:#x}")
            return banks[bank][i] & (mask if bank == "r" else MASK)

        def put(i, value, *, word=False):
            low = signed(value) if word else value
            r[i] = (r.get(i, 0) & ~mask) | (low & mask)

        def invoke(target):
            stub = m.stub(target)
            places = locations(stub.abi or spec.abi, stub.arity, stub.floats)
            args = [m.read((get(29)+i) & MASK) if b == "stack" else get(i, b) & MASK for b, i in places]
            for i in (*range(1, 16), 24, 25):
                if i not in stub.preserve_gpr:
                    r.pop(i, None)
                    quad.discard(i)
            for i in range(20):
                if i not in stub.preserve_fpr:
                    f.pop(i, None)
            result = m.call(stub, args)
            if stub.returns == 32:
                put(2, result, word=True)
            elif stub.returns == "float":
                f[0] = result & MASK
            elif stub.returns:
                raise OracleError("unsupported MIPS stub result")

        pc, pending = next(iter(self.words)), None
        for _ in range(8192):
            if pc not in self.blocks:
                raise OracleError(f"MIPS left slice at {pc:#x}")
            m.hit.add(self.blocks[pc])
            op, rs, rt, rd, sh, fun, imm = fields(self.words[pc])
            disp = signed(imm, 16)
            if pc in self.transfers:
                dest = self.transfers[pc]
                if op == 0:
                    dest = get(31) & MASK
                elif op == 1:
                    if (signed(get(rs), bits) >= 0) != bool(rt):
                        dest = pc+8
                elif op == 3:
                    put(31, pc+8, word=True)
                elif op == 17:
                    if condition is None:
                        raise OracleError("unknown COP1 condition")
                    if condition != bool(rt):
                        dest = pc+8
                elif op in (4, 5):
                    if (get(rs) == get(rt)) != (op == 4):
                        dest = pc+8
                elif op in (6, 7) and (signed(get(rs), bits) <= 0) != (op == 6):
                    dest = pc+8
                pending, pc = (op, dest), pc+4
                continue
            if op == 0:
                a, b = get(rs), get(rt)
                value = {0: b << sh, 2: (b & MASK) >> sh, 3: signed(b) >> sh, 33: a+b, 35: a-b,
                         36: a&b, 37: a|b, 38: a^b, 39: ~(a|b), 42: signed(a, bits) < signed(b, bits),
                         43: a<b, 45: a+b, 47: a-b}
                put(rd, value[fun], word=fun in (0, 2, 3, 33, 35))
            elif op in WIDTH:
                size, at = WIDTH[op], (get(rs)+disp) & MASK
                if at % size:
                    raise OracleError(f"unaligned MIPS access at {pc:#x}")
                if op == 31:
                    if rt not in quad:
                        raise OracleError(f"unknown upper half of r{rt} at {pc:#x}")
                    m.write(at, r[rt], size)
                elif op == 30:
                    r[rt] = m.read(at, size)
                    quad.add(rt)
                elif op in STORES:
                    m.write(at, get(rt, "f" if op == 57 else "r"), size)
                elif op == 49:
                    f[rt] = m.read(at)
                else:
                    val = m.read(at, size)
                    put(rt, signed(val, size*8) if op in (32, 33, 35) else val)
                if op in STORES:
                    m.stores_hit.add(pc)
            elif op == 17:
                if rs == 0:
                    put(rt, get(rd, "f"), word=True)
                else:
                    condition = cop1(get, f, rs, rt, rd, sh, fun, ee, condition)
            else:
                x = get(rs)
                value = {9: x+disp, 10: signed(x, bits) < disp, 11: x < (disp & mask),
                         12: x&imm, 13: x|imm, 14: x^imm, 15: imm<<16}[op]
                put(rt, value, word=op in (9, 15))
            r[0] = 0
            pc += 4
            if pending:
                kind, dest = pending
                pending = None
                if kind == 0:
                    if dest != EXIT or any(r.get(i) != v for i, v in saved.items()):
                        raise OracleError("changed saved register, ra, sp or gp")
                    if any(f.get(i) != v for i, v in fsaved.items()):
                        raise OracleError("changed saved FP register")
                    return m.finish(f.get(0) if spec.returns == "float" else r.get(2))
                if kind == 3:
                    if get(31) != pc or get(29) % 8:
                        raise OracleError("invalid MIPS call link or stack")
                    invoke(dest)
                    condition = None
                elif kind == 2 and dest not in self.words:
                    if (get(31) & MASK) != EXIT or any(r.get(i) != v for i, v in saved.items()):
                        raise OracleError("changed saved register, ra, sp or gp")
                    if any(f.get(i) != v for i, v in fsaved.items()):
                        raise OracleError("changed saved FP register")
                    invoke(dest)
                    return m.finish(f.get(0) if spec.returns == "float" else r.get(2))
                else:
                    pc = dest
        raise OracleError("MIPS instruction limit")
