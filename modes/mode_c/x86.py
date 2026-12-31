"""Win32 scalar interpreter over Zword instruction boundaries, and shared 32-bit call memory.

Only explicit instruction forms are modeled. Unknown state stops the judgement.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping

import capstone as cs

from modes.mode_c.blocks import Step, blocks_of
from modes.mode_c.fp import SSE, X87, Value, X87Stack, condition, scalar
from modes.mode_c.memory import Moment, Stack, seen_by_callees
from modes.mode_c.oracle import OracleError
from modes.mode_c.vectors import Call, Trace, Vector, junk
from modes.mode_c.zword_run import Return

MASK, SP, EXIT = 0xFFFFFFFF, 0x7F000000, 0x5AFE0000
STACK_SIZE, BUFFER = 16384, 0x71000000
PAINT = junk(STACK_SIZE + 512)
KEPT = ("ebx", "esi", "edi", "ebp")
LOW = {"al": "eax", "bl": "ebx", "cl": "ecx", "dl": "edx"}
REG_ARGS = {"cdecl": (), "stdcall": (), "thiscall": ("ecx",), "fastcall": ("ecx", "edx")}
JUMPS = {"je", "jne", "jmp", "jb", "jae", "ja", "jbe", "jg", "jle", "jl", "jge", "jp", "jnp"}


@dataclass(frozen=True)
class Stub:
    name: str
    arity: int
    abi: str = ""
    floats: tuple[int, ...] = ()
    returns: Return = 32
    pointer: int | None = None  # a nullable pointer result into mapped memory
    preserve_gpr: tuple[int, ...] = ()  # declared MIPS leaf-stub register effects
    preserve_fpr: tuple[int, ...] = ()


@dataclass(frozen=True)
class Contract:
    abi: str
    returns: Return = 32
    floats: tuple[int, ...] = ()  # indices of binary32 parameters
    stubs: Mapping[int, Stub] = field(default_factory=dict)
    regions: Mapping[int, bytes] = field(default_factory=dict)  # declared global bytes
    patches: Mapping[int, bytes] = field(default_factory=dict)  # e.g. a vtable pointer in arg0
    gp: int = 0x5AFE1000
    nullable_patches: Mapping[int, int] = field(default_factory=dict)


class Frame:
    def __init__(self, vector: Vector, fill: str, spec: Contract):
        self.spec, self.fill, self.results = spec, fill, dict(vector.results)
        self.stack_end = SP
        self.regions = [("", SP - STACK_SIZE, bytearray(PAINT if fill == "junk" else len(PAINT)))]
        self.args, self.writes, self.local = [], {}, {}
        self.names, self.moments, self.hit = [], [], set()
        self.stores_hit = set()
        for i, arg in enumerate(vector.arguments):
            if isinstance(arg, bytes):
                base = BUFFER + i * 0x10000
                self.regions.append((f"arg{i}", base, bytearray(arg)))
                arg = base
            self.args.append(arg)
        for base, data in spec.regions.items():
            self.regions.append((f"global@{base:#x}", base, bytearray(data)))
        ranges = sorted((base, base + len(data)) for _, base, data in self.regions)
        if (any(a <= 0 or b > MASK + 1 for a, b in ranges)
                or any(b > c for (_, b), (c, _) in zip(ranges, ranges[1:]))):
            raise OracleError("overlapping or invalid mapped regions")
        for at, raw in spec.patches.items():
            name, data, off = self.home(at, len(raw))
            if not name:
                raise OracleError("cannot patch stack")
            data[off:off+len(raw)] = raw

    def home(self, at, size):
        for name, base, data in self.regions:
            if base <= at and at + size <= base + len(data):
                return name, data, at - base
        raise OracleError(f"unmapped {size}-byte access at {at:#x}")

    def read(self, at, size=4):
        _, data, off = self.home(at, size)
        return int.from_bytes(data[off:off+size], "little")

    def write(self, at, value, size=4):
        name, data, off = self.home(at, size)
        if not name and at + size > self.stack_end:
            raise OracleError("store beyond incoming stack arguments")
        raw = (value & ((1 << (size * 8)) - 1)).to_bytes(size, "little")
        data[off:off+size] = raw
        for i, byte in enumerate(raw):
            if name:
                self.writes[name, off + i] = byte
            else:
                self.local[at + i] = byte

    def stub(self, target):
        if target not in self.spec.stubs:
            raise OracleError(f"undeclared call to {target:#x}")
        return self.spec.stubs[target]

    def call(self, stub, args):
        if len(self.names) >= 64 or len(args) != stub.arity:
            raise OracleError("call limit or incomplete arguments")
        stack = Stack(SP - STACK_SIZE, SP + 512, self.local.copy(), 4, "little")
        self.names.append(stub.name)
        self.moments.append(Moment(tuple(args), self.writes.copy(), stack))
        if not stub.returns:
            return None
        if stub.name not in self.results:
            raise OracleError(f"missing stub result for {stub.name}")
        return self.results[stub.name]

    def finish(self, value, extra=()):
        calls = tuple(Call(n, *seen) for n, seen in zip(self.names, seen_by_callees(self.moments)))
        bits = {"float": 32, "double": 64}.get(self.spec.returns, self.spec.returns)
        if bits and value is None:
            raise OracleError("return register is unknown")
        result = value & ((1 << bits) - 1) if bits else None
        return Trace(result, self.writes, calls, extra, frozenset(self.hit),
                     stores_hit=frozenset(self.stores_hit))


def locations(abi, count, floats):
    """Fastcall skips floating-point parameters. The this pointer is argument zero."""
    abi = abi.removeprefix("__")
    if abi not in REG_ARGS or abi == "thiscall" and (not count or 0 in floats):
        raise OracleError(f"invalid Win32 ABI or receiver: {abi}")
    regs = iter(REG_ARGS[abi])
    stack, places = 0, []
    for i in range(count):
        reg = next(regs, None) if i not in floats else None
        places.append(reg if reg else stack)
        stack += 0 if reg else 4
    return places, 0 if abi == "cdecl" else stack


def _writes_memory(ins):
    if ins.mnemonic in {"push", "call"}:
        return True  # implicit stack write
    return (ins.operands and ins.operands[0].type == cs.CS_OP_MEM and
            ins.mnemonic in {"mov", "movss", "pop", "add", "sub", "and", "or", "xor",
                             "inc", "dec", "fst", "fstp", "fistp", "fnstsw"})


class X86:
    def __init__(self, rows):
        decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
        decoder.detail = True
        self.rows, steps = {}, []
        for pc, raw, text in rows:
            ins = next(decoder.disasm(raw, pc), None)
            if not ins or ins.size != len(raw) or any(ins.prefix):
                raise OracleError(f"unsupported x86 encoding at {pc:#x}: {text}")
            self.rows[pc] = ins
            op, targets = ins.mnemonic, ()
            if op in X87 and any(a.type == cs.CS_OP_MEM and a.size == 10 for a in ins.operands):
                raise OracleError(f"unsupported x87 precision at {pc:#x}")
            if op in JUMPS:
                if ins.operands[0].type != cs.CS_OP_IMM:
                    raise OracleError(f"unknown jump target at {pc:#x}")
                targets = (ins.operands[0].imm & MASK,)
            elif op not in X87 | SSE | {"mov", "movzx", "lea", "ret", "call", "nop", "push", "pop", "leave",
                            "add", "sub", "and", "or", "xor", "inc", "dec", "cmp", "test",
                            "sahf", "int3"}:
                raise OracleError(f"unsupported x86 at {pc:#x}: {text}")
            steps.append(Step(pc, targets, op not in {"ret", "jmp", "int3"}))
        seen = set(self.rows)
        for step in steps:
            for target in step.targets:
                if target not in seen:
                    ins = self.rows[step.at]
                    if ins.mnemonic != "jmp":
                        raise OracleError("branch outside x86 slice")
        steps = [
            Step(s.at, tuple(t for t in s.targets if t in seen), s.falls)
            for s in steps
        ]
        self.blocks = blocks_of(steps)
        self.store_sites = frozenset(pc for pc in self.blocks if _writes_memory(self.rows[pc]))

    def run(self, m: Frame):
        spec, pc = m.spec, next(iter(self.rows))
        places, cleanup = locations(spec.abi, len(m.args), spec.floats)
        saved = {name: EXIT + i + 1 for i, name in enumerate(KEPT)}
        r, fp, flags, partial = dict(saved, esp=SP), X87Stack(), {}, {}
        m.stack_end = SP + 4 + 4 * sum(isinstance(p, int) for p in places)
        m.write(SP, EXIT)
        for place, value in zip(places, m.args):
            if isinstance(place, int):
                m.write(SP + 4 + place, value)
            else:
                r[place] = value

        def reg(name):
            if name in ("ax", "ah"):
                ax = partial["ax"] if "ax" in partial else reg("eax") & 65535
                return ax >> 8 if name == "ah" else ax
            if name in LOW:
                if name in partial:
                    return partial[name]
                return reg(LOW[name]) & 255
            if name not in r:
                raise OracleError(f"unknown register {name} at {pc:#x}")
            return r[name]

        def address(a):
            x = a.mem
            if x.segment:
                raise OracleError("segment override")
            base = reg(ins.reg_name(x.base)) if x.base else 0
            index = reg(ins.reg_name(x.index)) if x.index else 0
            return (base + index * x.scale + x.disp) & MASK

        def read(a):
            if a.type == cs.CS_OP_IMM:
                return a.imm & MASK
            if a.type == cs.CS_OP_REG:
                return reg(ins.reg_name(a.reg))
            return m.read(address(a), a.size)

        def write(a, value):
            if a.type == cs.CS_OP_REG:
                name = ins.reg_name(a.reg)
                if name in LOW:
                    whole = LOW[name]
                    if name == "al" and "ax" in partial:
                        partial["ax"] = (partial["ax"] & 0xff00) | (value & 255)
                    if whole in r:
                        r[whole] = (r[whole] & ~255) | (value & 255)
                    else:
                        partial[name] = value & 255
                    return
                if name == "ax" and op == "fnstsw":
                    if "eax" in r:
                        r["eax"] = (r["eax"] & 0xffff0000) | value
                    else:
                        partial.update(ax=value, al=value & 255)
                    return
                if name == "eax":
                    partial.pop("ax", None)
                if a.size != 4 and not (name.startswith("xmm") and op in SSE):
                    raise OracleError(f"unsupported register width at {pc:#x}")
                if name in LOW.values():
                    partial.pop(name[1] + "l", None)
                r[name] = value & MASK
            else:
                m.write(address(a), value, a.size)

        for _ in range(8192):
            if pc not in self.blocks:
                raise OracleError(f"x86 left slice at {pc:#x}")
            m.hit.add(self.blocks[pc])
            if pc in self.store_sites:
                m.stores_hit.add(pc)
            ins = self.rows[pc]
            op, args, after = ins.mnemonic, ins.operands, pc + ins.size
            if op == "ret":
                pop = read(args[0]) if args else 0
                if pop != cleanup or r["esp"] != SP or m.read(SP) != EXIT:
                    raise OracleError(f"bad stack or ret {pop}, expected cleanup {cleanup}")
                if any(r[k] != v for k, v in saved.items()):
                    raise OracleError("callee-saved register changed")
                if spec.returns in ("float", "double"):
                    if len(fp.stack) != 1:
                        raise OracleError("expected one x87 result in st(0)")
                    value = fp.stack[0].as_bits(4 if spec.returns == "float" else 8)
                else:
                    if fp.stack:
                        raise OracleError("unbalanced x87 stack")
                    low = {8: "al", 16: "ax"}.get(spec.returns)
                    value = reg(low) if low else r.get("eax")
                return m.finish(value, (("cleanup", pop),))
            if op == "push":
                value = read(args[0])
                r["esp"] -= 4
                m.write(r["esp"], value)
            elif op in ("pop", "leave"):
                if op == "leave":
                    r["esp"] = r["ebp"]
                value = m.read(r["esp"])
                r["esp"] += 4
                if op == "leave":
                    r["ebp"] = value
                else:
                    write(args[0], value)
            elif op in ("mov", "movzx", "lea"):
                write(args[0], address(args[1]) if op == "lea" else read(args[1]))
            elif op in SSE:
                scalar(op, args, read, write, flags)
            elif op in X87:
                fp.step(op, args, read, write, flags)
            elif op == "sahf":
                condition(flags, reg("ah"), sahf=True)
            elif op == "call":
                stub = m.stub(read(args[0]))
                locs, pop = locations(stub.abi or "cdecl", stub.arity, stub.floats)
                values = [reg(k) if isinstance(k, str) else m.read(r["esp"] + k) for k in locs]
                m.write(r["esp"] - 4, after)
                if fp.stack:
                    raise OracleError("live x87 state across stub")
                result = m.call(stub, values)
                r.pop("eax", None)
                fp = X87Stack()
                if stub.returns in ("float", "double"):
                    size = 4 if stub.returns == "float" else 8
                    fp.push(Value(result & ((1 << (8*size))-1), size))
                elif stub.returns == 32:
                    r["eax"] = result & MASK
                elif stub.returns:
                    raise OracleError("unsupported x86 stub result")
                partial.clear()
                r["esp"] += pop
                for k in list(r):
                    if k in ("ecx", "edx") or k.startswith("xmm"):
                        del r[k]
                flags.clear()
            elif op in JUMPS:
                if op != "jmp" and op not in flags:
                    raise OracleError(f"unknown flags at {pc:#x}")
                if op == "jmp" or flags[op]:
                    after = read(args[0])
                    if op == "jmp" and after not in self.rows:
                        stub = m.stub(after)
                        if r["esp"] != SP or m.read(SP) != EXIT:
                            raise OracleError(f"bad stack on tail call, esp={r['esp']:#x}")
                        if any(r[k] != v for k, v in saved.items()):
                            raise OracleError("callee-saved register changed")
                        if fp.stack:
                            raise OracleError("live x87 state across stub")
                        locs, stub_pop = locations(stub.abi or "cdecl", stub.arity, stub.floats)
                        if stub_pop != cleanup:
                            raise OracleError(f"tail call cleanup {stub_pop} != caller cleanup {cleanup}")
                        values = [reg(k) if isinstance(k, str) else m.read(SP + 4 + k) for k in locs]
                        result = m.call(stub, values)
                        if spec.returns == 0:
                            ret_val = None
                        elif spec.returns in ("float", "double"):
                            if stub.returns != spec.returns:
                                raise OracleError("tail-call stub return type mismatch")
                            ret_val = result
                        else:
                            if stub.returns != 32:
                                raise OracleError("tail-call stub return type mismatch")
                            ret_val = result
                        return m.finish(ret_val, (("cleanup", cleanup),))
            elif op in ("cmp", "test", "sub", "add", "inc", "dec", "and", "or", "xor"):
                a = args[0]
                width = 8 * a.size
                mask, sign = (1 << width) - 1, 1 << (width - 1)
                zero = op == "xor" and a.type == args[1].type == cs.CS_OP_REG and a.reg == args[1].reg
                x, y = (0, 0) if zero else (read(a), read(args[1]) & mask if len(args) > 1 else 1)
                sub, add = op in ("cmp", "sub", "dec"), op in ("add", "inc")
                z = (x-y if sub else x+y if add else x|y if op == "or" else x^y if op == "xor" else x&y) & mask
                overflow = ((x ^ y) if sub else ~(x ^ y) if add else 0) & (x ^ z) & sign
                lt = bool(z & sign) != bool(overflow)
                carry = x < y if sub else add and x + y > mask
                flags = dict(je=z == 0, jne=z != 0, jl=lt, jge=not lt, jg=not lt and z != 0, jle=lt or not z)
                odd = (z & 255).bit_count() % 2
                flags.update(jp=not odd, jnp=bool(odd))
                if op not in ("inc", "dec"):
                    flags.update(jb=carry, jae=not carry, ja=not carry and z != 0, jbe=carry or not z)
                if op not in ("cmp", "test"):
                    write(a, z)
            elif op != "nop":
                raise OracleError(f"unsupported {op} at {pc:#x}")
            pc = after
        raise OracleError("x86 instruction limit")
