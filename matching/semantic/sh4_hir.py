"""Little-endian SH-4 single-precision lifting. No translator or source-text stage."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from arch.sh_insns import branch_of, pool_load, sign_extend

from .idioms import fold_hir_division


@dataclass(eq=False)
class Value:
    op: str
    args: tuple = ()
    kind: str = "int"


@dataclass
class Block:
    pc: int
    values: list[Value] = field(default_factory=list)
    edges: tuple[int, ...] = ()
    condition: Value | None = None
    result: Value | None = None
    state: dict = field(default_factory=dict, repr=False)
    inputs: dict = field(default_factory=dict, repr=False)
    last_result: str | None = None


@dataclass
class Sh4HirFunction:
    va: int
    blocks: dict[int, Block] = field(default_factory=dict)
    param_regs: tuple[str, ...] = ()
    field_accesses: set[tuple[str, int]] = field(default_factory=set)
    callees: set[int] = field(default_factory=set)
    return_kind: str = "void"
    unsupported_opcodes: list[tuple[int, int]] = field(default_factory=list)
    pool_words: set[int] = field(default_factory=set)


def const(x):
    return Value("const", (x,))


def address(v):
    offset = 0
    while v.op == "+" and v.args[1].op == "const":
        offset += v.args[1].args[0]
        v = v.args[0]
    return v, offset


def _read(b, key):
    if key not in b.state:
        b.inputs[key] = b.state[key] = Value("input", (), "float" if str(key).startswith("fr") else "int")
    return b.state[key]


def _ssa(fn, exits):
    """Demand-driven phi placement. An input never read in a successor needs no phi."""
    preds = {pc: [] for pc in fn.blocks}
    preds[fn.va].append(None)
    for b in fn.blocks.values():
        for dest in b.edges:
            preds[dest].append(b.pc)
    params = {}
    todo = list(fn.blocks.values())
    done = set()
    while todo:
        b = todo.pop()
        for key, v in list(b.inputs.items()):
            if v in done:
                continue
            done.add(v)
            incoming = []
            for p in preds[b.pc]:
                if p is None:
                    arg = params.setdefault(key, Value("param", (key,), v.kind))
                else:
                    parent = fn.blocks[p]
                    if key not in parent.state:
                        todo.append(parent)
                    arg = _read(parent, key)
                incoming.append((p, arg))
            v.op, v.args = "phi", tuple(incoming)
    aliases = {}

    def resolve(v):
        path = []
        while v in aliases:
            path.append(v)
            v = aliases[v]
        for p in path:
            aliases[p] = v
        return v

    changed = True
    while changed:
        changed = False
        for v in done - aliases.keys():
            choices = {resolve(a) for _, a in v.args} - {v}
            if len(choices) == 1:
                aliases[v] = choices.pop()
                changed = True
    live, todo = set(), []
    for b in fn.blocks.values():
        for v in b.values:
            v.args = tuple(resolve(a) for a in v.args)
        if b.pc in exits and fn.return_kind != "void":
            b.result = resolve(b.state["fr0" if fn.return_kind == "float" else "r0"])
            todo.append(b.result)
        if b.condition:
            b.condition = resolve(b.condition)
            todo.append(b.condition)
        todo.extend(v for v in b.values if v.op in ("store", "call"))
    for b in fn.blocks.values():
        for v in reversed(b.values):
            fold_hir_division(v)
    while todo:
        v = todo.pop()
        if v in live or v.op in ("const", "param"):
            live.add(v)
            continue
        live.add(v)
        if v.op == "phi":
            v.args = tuple((p, resolve(a)) for p, a in v.args)
            todo.extend(a for _, a in v.args)
        else:
            todo.extend(v.args)
    for v in live:
        if v.op in ("load", "store"):
            base, off = address(v.args[0])
            if base.op == "param":
                fn.field_accesses.add((base.args[0], off))
        if v.op == "call" and v.args[0].op == "const":
            fn.callees.add(v.args[0].args[0])
    for b in fn.blocks.values():
        b.values = [v for v in (*b.inputs.values(), *b.values) if v in live]
        b.inputs.clear()
        b.state.clear()
    fn.param_regs = tuple(sorted((k for k, v in params.items() if v in live),
                                 key=lambda r: (r.startswith("fr"), len(r), r)))


def _decode(b, w, pool):
    n, m, lo, imm = w >> 8 & 15, w >> 4 & 15, w & 15, w & 255
    rn, rm, fn, fm = f"r{n}", f"r{m}", f"fr{n}", f"fr{m}"
    top, op, byte = w >> 12, w & 0xF00F, w >> 8
    s = b.state

    def read(k):
        return _read(b, k)

    def val(name, *args, kind="int"):
        v = Value(name, args, kind)
        b.values.append(v)
        return v

    def mem(load, base, reg, size, off=0):
        kind = ("int8_t", "int16_t", "int32_t", "float")[size]
        if base == "r15" and size == 2 and isinstance(off, int) and s["sp"] + off*4 < 0:
            slot = f"stack{s['sp'] + off*4}"
            s[reg if load else slot] = read(slot if load else reg)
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

    if w == 9:
        return
    if pool is not None:
        s[rn if byte != 0xC7 else "r0"] = const(pool)
    elif top == 14:
        s[rn] = const(sign_extend(imm, 8))
    elif op in (0x6003, 0xF00C):
        s[rn if top == 6 else fn] = read(rm if top == 6 else fm)
    elif byte == 0x7F:
        s["sp"] = s.get("sp", 0) + sign_extend(imm, 8)
        s[rn] = val("+", read(rn), const(sign_extend(imm, 8)))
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
    elif w & 0xFF0F == 0x2F06 or w == 0x4F22:
        s["sp"] = s.get("sp", 0) - 4
        s[f"stack{s['sp']}"] = read("pr" if w == 0x4F22 else rm)
    elif w & 0xF0FF == 0x60F6 or w == 0x4F26:
        s["pr" if w == 0x4F26 else rn] = read(f"stack{s.get('sp', 0)}")
        s["sp"] = s.get("sp", 0) + 4
    elif op in (0x300C, 0x3008, 0x0007, 0x2009, 0x200A, 0x200B):
        name = {12: "+", 8: "-", 7: "*", 9: "&", 10: "^", 11: "|"}[lo]
        s["macl" if lo == 7 else rn] = val(name, read(rn), read(rm))
    elif op in (0x3005, 0x300D):
        x, y = read(rn), read(rm)
        s["mach"] = val("umulhi" if lo == 5 else "smulhi", x, y)
        s["macl"] = val("*", x, y)
    elif op == 0x000A and m in (0, 1, 5):
        s[rn] = read({0: "mach", 1: "macl", 5: "fpul"}[m])
    elif w & 0xF0FF == 0x405A:
        s["fpul"] = read(rn)
    elif op in (0x6007, 0x6008, 0x6009, 0x600B, 0x600C, 0x600D, 0x600E, 0x600F):
        s[rn] = val(("~", "swapb", "swapw", "", "neg", "uint8_t", "uint16_t", "int8_t", "int16_t")[lo-7], read(rm))
    elif op in (0x400C, 0x400D) and read(rm).op == "const":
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


def lift_sh4(va: int, code: bytes, image_read: Callable[[int, int], bytes] | None = None,
             *, return_kind: str | None = None) -> Sh4HirFunction:
    """Lift reachable code. Unknown words, missing slots and unreadable literals block emission."""
    fn = Sh4HirFunction(va)
    work, exits, seen = [va], set(), set()
    targets, pending, visited = {va}, [va], set()
    # Discover leaders by following control flow. Never scan through a return into a pool.
    while pending:
        at = pending.pop()
        while va <= at <= va+len(code)-2 and at not in visited and at not in fn.pool_words:
            visited.add(at)
            raw = int.from_bytes(code[at-va:at-va+2], "little")
            if lit := pool_load(raw, at):
                fn.pool_words.update(range(lit.address, lit.address+lit.width, 2))
            br = branch_of(raw, at)
            if br and br.target is not None and not br.is_call:
                targets.add(br.target)
                pending.append(br.target)
            if br and not br.falls_through:
                break
            at += 4 if br and br.delayed else 2

    def word(pc):
        i = pc-va
        if i < 0 or i+2 > len(code) or pc in fn.pool_words:
            raise ValueError
        seen.add(pc)
        return int.from_bytes(code[i:i+2], "little")

    def decode(pc, w):
        value = None
        if lit := pool_load(w, pc):
            a, width = lit.address, lit.width
            value = a
            if width:
                fn.pool_words.update(range(a, a+width, 2))
                if seen & fn.pool_words:
                    raise ValueError
                data = code[a-va:a-va+width] if va <= a <= va+len(code)-width else (
                    image_read(a, width) if image_read else None)
                if not data or len(data) != width:
                    raise ValueError
                value = int.from_bytes(data, "little", signed=width == 2)
        previous = b.state.get("r0"), b.state.get("fr0")
        _decode(b, w, value)
        for reg, old, kind in zip(("r0", "fr0"), previous, ("int", "float")):
            result = b.state.get(reg)
            if result is not old and result is not b.inputs.get(reg):
                b.last_result = kind

    depths = {va: 0}
    while work:
        pc = work.pop()
        if pc in fn.blocks:
            continue
        fn.blocks[pc] = b = Block(pc)
        b.state["sp"] = depths[pc]
        w = -1
        try:
            while True:
                w = word(pc)
                br = branch_of(w, pc)
                if not br:
                    decode(pc, w)
                    pc += 2
                    if pc not in targets:
                        continue
                    b.edges = (pc,)
                    break
                if br.kind in ("rte", "braf", "bsrf"):
                    raise ValueError
                target = _read(b, f"r{br.register}") if br.register is not None else const(br.target)
                if br.kind[:2] in ("bt", "bf"):
                    b.condition = _read(b, "T")
                if br.delayed:
                    pc += 2
                    w = word(pc)
                    decode(pc, w)
                pc += 2
                if br.kind == "rts":
                    exits.add(b.pc)
                elif br.kind == "jmp" and target.op == "const" and va <= target.args[0] < va+len(code):
                    if target.args[0] & 1 or target.args[0] in seen - targets:
                        raise ValueError
                    targets.add(target.args[0])
                    b.edges = (target.args[0],)
                elif br.is_call or br.kind == "jmp":
                    args = [b.state[k] for k in ("r4", "r5", "r6", "r7", "fr4", "fr5", "fr6", "fr7")
                            if k in b.state]
                    result = Value("call", (target, *args))
                    b.values.append(result)
                    b.state["r0"] = result
                    b.last_result = "int"
                    if br.kind == "jmp":
                        exits.add(b.pc)
                    else:
                        continue
                elif b.condition:
                    b.edges = (br.target, pc) if br.kind.startswith("bt") else (pc, br.target)
                else:
                    b.edges = (br.target,)
                break
            for edge in b.edges:
                if depths.setdefault(edge, b.state["sp"]) != b.state["sp"]:
                    raise ValueError
                work.append(edge)
        except (ValueError, IndexError, KeyError):
            fn.unsupported_opcodes.append((pc, w))
    if not fn.unsupported_opcodes:
        # Without a signature the ABI result is a hint. Prefer the last
        # result write in an exit block over earlier scratch values.
        kinds = {fn.blocks[e].last_result for e in exits} - {None}
        kinds = kinds or {b.last_result for b in fn.blocks.values()}
        fn.return_kind = return_kind or ("float" if "float" in kinds else "int" if "int" in kinds else "void")
        for pc in exits:
            if fn.return_kind != "void":
                _read(fn.blocks[pc], "fr0" if fn.return_kind == "float" else "r0")
        _ssa(fn, exits)
    return fn
