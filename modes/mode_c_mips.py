"""Little-endian MIPS32 and the 32-bit scalar subset shared with R5900.

Integer subset: fixed shifts, addu/subu, and/or/xor/nor, slt[u], addiu, slti[u], andi/ori/xori,
lui, lb[u]/lh[u]/lw, sb/sh/sw. Transfers: j/jal, jr ra, beq/bne/blez/bgtz, each with one
ordinary delay slot. Floating point: binary32 transport via lwc1/swc1, mfc1/mtc1 and mov.s.
EE also accepts daddu with one zero operand (word move). No branch-likely, wide arithmetic,
multimedia, arithmetic FP or unaligned accesses.
"""
from __future__ import annotations

from arch.mips import jump_target
from modes.mode_c_blocks import Step, blocks_of
from modes.mode_c_oracle import OracleError
from modes.mode_c_x86 import EXIT, MASK, SP, Frame

SAVED = (*range(16, 24), 28, 29, 30, 31)
WIDTH = {32: 1, 33: 2, 35: 4, 36: 1, 37: 2, 40: 1, 41: 2, 43: 4, 49: 4, 57: 4}


def signed(x, bits=32):
    sign = 1 << (bits - 1)
    return (x ^ sign) - sign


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


def supported(word):
    op, rs, rt, rd, sh, fun, imm = fields(word)
    if op == 0:
        return (word == 0x03E00008 or rs == 0 and fun in (0, 2, 3)
                or sh == 0 and fun in (33, 35, 36, 37, 38, 39, 42, 43))
    if op == 17:
        return rs in (0, 4) and word & 2047 == 0 or rs == 16 and rt == 0 and fun == 6
    return (op in WIDTH or op in (2, 3, 4, 5, 9, 10, 11, 12, 13, 14)
            or op in (6, 7) and not rt or op == 15 and not rs)


class Mips:
    def __init__(self, rows, *, ee=False):
        self.words, self.transfers = {}, {}
        steps, slots = [], {}
        for pc, raw, text in rows:
            w = int.from_bytes(raw, "little")
            op, rs, rt, _, sh, fun, imm = fields(w)
            move = ee and op == sh == 0 and fun == 45 and (rs == 0 or rt == 0)
            if pc % 4 or len(raw) != 4 or not (move or supported(w)):
                raise OracleError(f"unsupported MIPS at {pc:#x}: {text} ({w:#010x})")
            self.words[pc] = (w & ~63) | 33 if move else w  # addu has the same low word
            # The slot belongs to the predecessor. Its outgoing edges are the transfer's.
            step = slots.get(pc, Step(pc))
            steps.append(step)
            if op in range(2, 8) or w == 0x03E00008:
                if pc in slots:
                    raise OracleError("transfer in delay slot")
                target = jump_target(w, pc) if op in (2, 3) else pc + 4 + 4*signed(imm, 16)
                self.transfers[pc] = target
                targets = () if op in (0, 3) else (target,)
                falls = op not in (0, 2) and not (op == 4 and rs == rt)
                slots[pc+4] = Step(pc+4, targets, falls)
        if slots.keys() - self.words.keys():
            raise OracleError("missing delay slot")
        if any(t not in self.words or t in slots for s in steps for t in s.targets):
            raise OracleError("branch outside slice or into delay slot")
        self.blocks = blocks_of(steps)

    def run(self, m: Frame):
        spec = m.spec
        saved = {i: EXIT+i for i in SAVED}
        saved.update({28: spec.gp, 29: SP, 31: EXIT})
        fsaved = {i: EXIT+64+i for i in range(20, 32)}
        r, f = {0: 0, **saved}, fsaved.copy()
        banks = {"r": r, "f": f}
        m.stack_end = SP + (16 if spec.abi == "o32" else 0)
        for (bank, index), arg in zip(locations(spec.abi, len(m.args), spec.floats), m.args):
            if bank == "stack":
                m.stack_end = SP + index + 4
                m.write(SP + index, arg)
            else:
                banks[bank][index] = arg

        def get(i, bank="r"):
            if i not in banks[bank]:
                raise OracleError(f"unknown {bank}{i} at {pc:#x}")
            return banks[bank][i]

        def invoke(target):
            stub = m.stub(target)
            places = locations(stub.abi or spec.abi, stub.arity, stub.floats)
            args = [m.read(get(29)+i) if b == "stack" else get(i, b) for b, i in places]
            for i in (*range(1, 16), 24, 25):
                r.pop(i, None)
            for i in range(20):
                f.pop(i, None)
            r[2] = m.call(stub, args)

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
                    dest = get(31)
                elif op == 3:
                    r[31] = pc+8
                elif op in (4, 5):
                    if (get(rs) == get(rt)) != (op == 4):
                        dest = pc+8
                elif op in (6, 7) and (signed(get(rs)) <= 0) != (op == 6):
                    dest = pc+8
                pending, pc = (op, dest), pc+4
                continue
            if op == 0:
                a, b = get(rs), get(rt)
                value = {0: b << sh, 2: b >> sh, 3: signed(b) >> sh, 33: a+b, 35: a-b,
                         36: a&b, 37: a|b, 38: a^b, 39: ~(a|b), 42: signed(a)<signed(b), 43: a<b}
                r[rd] = value[fun] & MASK
            elif op in WIDTH:
                size, at = WIDTH[op], (get(rs)+disp) & MASK
                if at % size:
                    raise OracleError(f"unaligned MIPS access at {pc:#x}")
                if op in (40, 41, 43, 57):
                    m.write(at, get(rt, "f" if op == 57 else "r"), size)
                elif op == 49:
                    f[rt] = m.read(at)
                else:
                    val = m.read(at, size)
                    r[rt] = signed(val, size*8) & MASK if op in (32, 33) else val
            elif op == 17:
                if rs == 0:
                    r[rt] = get(rd, "f")
                elif rs == 4:
                    f[rd] = get(rt)
                else:
                    f[sh] = get(rd, "f")
            else:
                x = get(rs)
                r[rt] = {9: x+disp, 10: signed(x)<disp, 11: x<(disp & MASK), 12: x&imm,
                         13: x|imm, 14: x^imm, 15: imm<<16}[op] & MASK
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
                else:
                    pc = dest
        raise OracleError("MIPS instruction limit")
