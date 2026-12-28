"""VC71 source candidates for templated range helpers and small class methods."""


def end_stride(instructions):
    """Recover the coefficients of base (EDI) and count (ESI) in EAX."""
    regs = {"edi": (1, 0), "esi": (0, 1), None: (0, 0)}
    cleanup = False
    for i in instructions:
        if i.mnemonic == "add" and i.op_str == "esp, 0x14":
            if cleanup:
                return
            cleanup = True
            continue
        if len(i.operands) != 2 or i.operands[0].type != 1:
            return
        dst, src = i.operands
        name = i.reg_name(dst.reg)
        if name not in ("eax", "edx", "ecx"):
            return
        if i.mnemonic == "lea" and src.type == 3:
            if src.mem.segment or src.mem.disp:
                return
            a = regs.get(i.reg_name(src.mem.base) if src.mem.base else None)
            b = regs.get(i.reg_name(src.mem.index) if src.mem.index else None)
            factor = src.mem.scale
        elif i.mnemonic == "shl" and src.type == 2 and 0 <= src.imm < 32:
            a, b, factor = (0, 0), regs.get(name), 1 << src.imm
        elif i.mnemonic in ("add", "sub", "mov") and src.type == 1:
            a = (0, 0) if i.mnemonic == "mov" else regs.get(name)
            b = regs.get(i.reg_name(src.reg))
            factor = -1 if i.mnemonic == "sub" else 1
        else:
            return
        if a is None or b is None:
            return
        regs[name] = tuple(x + factor*y for x, y in zip(a, b))
    base, stride = regs.get("eax", (0, 0))
    if cleanup and base == 1 and 0 < stride <= 65536:
        return stride


def _forward(s, m):
    if s[-1].op_str != "0xc":
        return
    if m.startswith("mov push mov push mov push push mov push push push call "):
        if not m.endswith("pop pop ret") or s[7].op_str != "ecx, dword ptr [esp + 0x1c]":
            return
        stride = end_stride(s[12:-3])
        if not stride:
            return
        decl = f"struct T {{ char bytes[{stride}]; }};"
        result = "void"
        body = "transfer(first, count, value, this, value);\n    return first + count;"
        kind = "end"
        call = s[11]
    elif m == "mov mov push mov push mov push push push call add ret":
        if s[5].op_str != "ecx, dword ptr [esp + 0x14]" or s[10].op_str != "esp, 0x14":
            return
        decl, result, kind = "struct T;", "T *", "forward"
        body = "return transfer(first, count, value, this, value);"
        call = s[9]
    else:
        return
    if call.operands[0].type != 2 or s[0].op_str != "eax, dword ptr [esp + 0xc]":
        return
    src = f"""{decl}
extern "C" {result} transfer(T *, unsigned, T *, void *, T *);
struct Self {{ T *run(T *, unsigned, T *); }};
T *Self::run(T *first, unsigned count, T *volatile value) {{
    {body}
}}
"""
    return kind, src, {"_transfer": call.operands[0].imm}


def _offset(i, pos, base="ecx", size=4):
    op = i.operands[pos]
    if (op.type == 3 and not op.mem.index and not op.mem.segment
            and i.reg_name(op.mem.base) == base and op.size == size
            and 0 <= op.mem.disp <= 0x100000 and op.mem.disp % size == 0):
        return op.mem.disp


def _pad(n):
    return f"char pad[{n}]; " if n else ""


def _flag(s):
    shift = s[1].operands[1]
    mask = s[3].operands[1]
    size = s[4].operands[0].size
    storage = {1: "unsigned char", 2: "unsigned short", 4: "unsigned"}.get(size)
    read = s[2].operands[1].size
    if not storage or not 0 < read <= size:
        return
    off = _offset(s[2], 1, size=read)
    if (off is None or off != _offset(s[4], 0, size=size) or shift.type != 2 or mask.type != 2
            or not 0 < shift.imm < 32 or s[-1].op_str != "4"):
        return
    bits = (mask.imm & 0xffffffff) >> shift.imm
    if not bits or bits & (bits+1) or bits << shift.imm != (mask.imm & 0xffffffff):
        return
    if shift.imm + bits.bit_length() > read * 8:
        return
    arg = "unsigned char" if s[0].operands[1].size == 1 else "unsigned"
    return "flag", f"""struct Self {{
    {_pad(off)}{storage} low:{shift.imm}, field:{bits.bit_length()};
    void run({arg});
}};
void Self::run({arg} value) {{ field = value; }}
""", {}


def small_method(s):
    """Return kind, C++ source and bindings. Require exact linked comparison."""
    if not s or s[-1].mnemonic != "ret":
        return
    m = " ".join(i.mnemonic for i in s)
    if m in ("mov shl xor and xor ret", "movzx shl xor and xor ret"):
        return _flag(s)
    if m == "push mov test je mov lea mov mov push mov sub sar push call pop ret":
        if (s[13].operands[0].type != 2 or _offset(s[1], 1) != 8 or _offset(s[4], 1) != 0
                or s[11].op_str != "eax, 2" or s[6].op_str != "byte ptr [esp], 0"):
            return
        return "range", """struct Tag { char value; Tag() : value(0) {} };
extern "C" void __fastcall process(int *, int *, int, Tag);
struct Self { int *first; int reserved; int count; void run(); };
void Self::run() {
    if (count) {
        int *last = first + count;
        process(first, last, last - first, Tag());
    }
}
""", {"@process@16": s[13].operands[0].imm}
    if m == "mov call neg sbb add ret":
        offset = _offset(s[1], 0, "eax")
        if offset is None or offset > 4096 or s[4].op_str != "eax, 1":
            return
        slots = [f"virtual void slot{i}();" for i in range(offset//4)]
        lines = [" ".join(slots[i:i+6]) for i in range(0, len(slots), 6)]
        methods = "\n".join(lines)
        query = "bool" if s[2].op_str == "al" else "int"
        if s[-1].op_str not in ("", "4"):
            return
        arg = "unsigned" if s[-1].op_str else ""
        return "negate", f"""struct Self {{
{methods}
    virtual {query} query();
    int run({arg});
}};
int Self::run({arg}) {{ return !query(); }}
""", {}
    if m == "mov mov add mov mov mov mov mov ret" and s[2].op_str.startswith("ecx, "):
        off = s[2].operands[1]
        if off.type != 2 or not 0 < off.imm <= 0x100000 or off.imm % 4:
            return
        return "assign", f"""struct T {{ int words[3]; }};
struct Self {{ {_pad(off.imm)}T value; void run(const T *); }};
void Self::run(const T *src) {{ value = *src; }}
""", {}
    if m in ("mov xor cmp sete mov ret", "mov xor cmp setne mov ret", "mov xor cmp setge mov ret"):
        a, b = _offset(s[0], 1), _offset(s[2], 1)
        op = {"sete": "==", "setne": "!=", "setge": ">="}[s[3].mnemonic]
        if a is not None and b is not None and a != b:
            lo, hi = sorted((a, b))
            gap = f"char gap[{hi-lo-4}]; " if hi-lo > 4 else ""
            return "compare", f"""struct Self {{
    {_pad(lo)}int f{lo}; {gap}int f{hi};
    bool run();
}};
bool Self::run() {{ return f{a} {op} f{b}; }}
""", {}
        child = _offset(s[2], 0, "eax")
        if a is not None and child is not None and s[4].op_str == "eax, ecx":
            if s[2].operands[1].type == 2:
                constant = s[2].operands[1].imm
            elif s[1].op_str == "ecx, ecx" and s[2].op_str.endswith(", ecx"):
                constant = 0
            else:
                return
            if s[-1].op_str not in ("", "4"):
                return
            arg = "unsigned" if s[-1].op_str else ""
            return "child", f"""struct Item {{ {_pad(child)}int value; }};
struct Self {{ {_pad(a)}Item *item; int run({arg}); }};
int Self::run({arg}) {{ return item->value {op} {constant}; }}
""", {}
    if m in ("mov xor cmp sete ret", "mov xor cmp setne ret", "mov xor cmp setle ret"):
        op = {"sete": "==", "setne": "!=", "setle": "<="}[s[3].mnemonic]
        offset = _offset(s[0], 1)
        if offset is not None and s[2].operands[1].type == 2:
            args, expr = "", f"value {op} {s[2].operands[1].imm}"
        elif s[0].op_str == "edx, dword ptr [esp + 4]" and _offset(s[2], 1) is not None:
            offset = _offset(s[2], 1)
            args, expr = "int input", f"input {op} value"
        else:
            return
        return "scalar", f"""struct Self {{ {_pad(offset)}int value; int run({args}); }};
int Self::run({args}) {{ return {expr}; }}
""", {}
    return _forward(s, m)


def method_tail(s):
    """Return a method candidate with its explicitly bound external tail jump."""
    if not s or s[-1].mnemonic != "jmp" or s[-1].operands[0].type != 2:
        return
    m = " ".join(i.mnemonic for i in s)
    target = s[-1].operands[0].imm
    if m == "mov mov push push call add mov mov jmp":
        if (s[4].operands[0].type != 2 or s[7].operands[1].type != 2
                or s[0].op_str != "eax, dword ptr [esp + 8]"
                or s[1].op_str != "eax, dword ptr [eax]" or s[5].op_str != "esp, 8"
                or s[2].op_str != "eax" or s[3].op_str != "eax"):
            return
        tag = s[7].operands[1].imm & 0xffffffff
        source = f"""extern "C" int calc(int, int);
extern "C" int next(unsigned, int);
extern "C" int run(unsigned, const int *p) {{
    return next({tag:#x}u, calc(*p, *p));
}}
"""
        return "tag", source, {"_calc": s[4].operands[0].imm, "_next": target}, {}, ("_next",)
    if m == "push mov mov call test je mov push mov call mov call mov pop jmp":
        off = _offset(s[3], 0, "eax")
        if (off is None or off > 4096 or _offset(s[9], 0, "edx") != off
                or s[11].operands[0].type != 2 or s[5].operands[0].type != 2
                or s[5].operands[0].imm != s[12].address):
            return
        slots = [f"virtual void f{i}();" for i in range(off//4)]
        methods = "\n".join(" ".join(slots[i:i+6]) for i in range(0, len(slots), 6))
        source = f"""struct Self;
struct T {{ void use(Self *); }};
struct Self {{
{methods}
    virtual T *get();
    void base();
    void run();
}};
void Self::run() {{
    if (get()) get()->use(this);
    base();
}}
"""
        name = "?base@Self@@QAEXXZ"
        bindings = {name: target, "?use@T@@QAEXPAUSelf@@@Z": s[11].operands[0].imm}
        return "query", source, bindings, {}, (name,)
