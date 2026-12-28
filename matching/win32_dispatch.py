"""VC71 dispatch source candidates. Slot identity does not resolve the callee."""


def _field(i, pos, base):
    op = i.operands[pos]
    if (op.type == 3 and not op.mem.segment and not op.mem.index
            and i.reg_name(op.mem.base) == base and op.size == 4
            and 0 <= op.mem.disp <= 65536 and not op.mem.disp % 4):
        return op.mem.disp


def _pad(n, name="pad"):
    return f"char {name}[{n}]; " if n else ""


def _table(entries):
    methods = [f"virtual {entries.get(i, f'void reserved{i}()')};"
               for i in range(max(entries)+1)]
    lines = [" ".join(methods[i:i+6]) for i in range(0, len(methods), 6)]
    return "struct Target {\n" + "\n".join(lines) + "\n};\n"


def _method(fields, body, result="int", args=""):
    return (f"struct Self {{ {fields} {result} run({args}); }};\n"
            f"{result} Self::run({args}) {{ {body} }}\n")


def _guard(s, m, slot):
    load = m.startswith("mov")
    offset = _field(s[0], int(load), "ecx")
    if offset is None:
        return
    zero = next(i for i in s if i.mnemonic == "xor")
    if zero.op_str not in ("al, al", "eax, eax"):
        return
    result = "bool" if zero.op_str == "al, al" else "int"
    ret = next(i for i in s if i.mnemonic == "ret")
    size = ret.operands[0].imm if ret.operands else 0
    if size % 4 or not 0 <= size <= 64:
        return
    names = [f"a{i}" for i in range(size//4)]
    args = ", ".join("int "+n for n in names)
    table = _table({slot: f"{result} invoke({args})"})
    check = "p"
    body = ""
    if load:
        body = "Target *q = p; "
        check = "q"
    fields = _pad(offset) + "Target *p;"
    receiver = "p"
    if m == "mov test je mov jmp xor ret":
        receiver = "q"
    elif m == "cmp jne xor ret mov mov jmp":
        actual = _field(s[4], 1, "ecx")
        if actual is None:
            return
        if actual > offset:
            fields = _pad(offset) + "int enabled; " + _pad(actual-offset-4, "gap") + "Target *p;"
            check = "enabled"
    call = f"return {receiver}->invoke({', '.join(names)});"
    if "jne" in m:
        body += f"if (!{check}) return 0; {call}"
    else:
        body += f"if ({check}) {call} return 0;"
    return "guard", table + _method(fields, body, result, args), {}


def _indexed(s, slot):
    index = _field(s[0], 1, "ecx")
    op = s[1].operands[1]
    if (index is None or op.type != 3 or op.mem.segment or op.mem.scale != 4
            or s[1].reg_name(op.mem.base) != "ecx" or s[1].reg_name(op.mem.index) != "eax"):
        return
    start = op.mem.disp
    if start % 4 or not 0 <= start <= 65536 or start == index:
        return
    if index > start:
        fields = _pad(start) + f"Target *items[{(index-start)//4}]; unsigned index;"
    else:
        fields = (_pad(index) + "unsigned index; " + _pad(start-index-4, "gap")
                  + "Target *items[];")
    return "indexed", _table({slot: "int invoke()"}) + _method(
        fields, "return items[index]->invoke();"), {}


def _lazy(s, slot):
    base = _field(s[4], 1, "esi")
    key = _field(s[5], 1, "eax")
    first = _field(s[14], 0, "edx")
    second = _field(s[19], 0, "edx")
    if (None in (base, key, first, second) or first == second or max(first, second) > 4096
            or s[7].operands[0].type != 2 or _field(s[2], 0, "esi") != base+12
            or _field(s[8], 1, "esi") != base+4 or _field(s[16], 1, "esi") != base+8):
        return
    a, b = first//4, second//4
    entries = {a: "int initA(int)", b: "int initB(int)"}
    if slot in entries:
        name = "initA" if slot == a else "initB"
        args, call = "int value", f"{name}(value)"
    else:
        entries[slot] = "int invoke()"
        args, call = "", "invoke()"
    pre = _table(entries) + f'struct Config {{ {_pad(key)}int key; }};\nextern "C" Target *make(int);\n'
    fields = _pad(base) + "Config *cfg; int x, y; Target *p;"
    body = ("if (!p) { p = make(cfg->key); p->initA(x); p->initB(y); } "
            f"return p->{call};")
    return "lazy", pre + _method(fields, body, args=args), {"_make": s[7].operands[0].imm}


def _global(s, slot):
    root = s[0].operands[1]
    a, b = _field(s[1], 1, "eax"), _field(s[2], 1, "ecx")
    if (root.type != 3 or root.mem.base or root.mem.index or root.mem.segment
            or not root.mem.disp or None in (a, b)):
        return
    source = f"""struct Target;
struct Table {{ {_pad(slot*4)}int (*invoke)(Target *); }};
struct Target {{ Table *table; }};
struct B {{ {_pad(b)}Target *p; }};
struct A {{ {_pad(a)}B *b; }};
extern "C" A *root;
extern "C" int run(int) {{ Target *p = root->b->p; return p->table->invoke(p); }}
"""
    return "global", source, {"_root": root.mem.disp & 0xffffffff}


def dispatch_source(s):
    """Recover one tail slot. Always verify the complete compiled object separately."""
    jumps = [i for i in s if i.mnemonic == "jmp"]
    if len(jumps) != 1:
        return
    jump = jumps[0]
    disp = next((d for reg in ("eax", "edx") if (d := _field(jump, 0, reg)) is not None), None)
    if disp is None or disp > 4096:
        return
    slot = disp//4
    m = " ".join(i.mnemonic for i in s)
    if m in ("cmp je mov mov jmp xor ret", "cmp jne xor ret mov mov jmp",
             "mov test je mov jmp xor ret", "mov test jne xor ret mov mov jmp"):
        return _guard(s, m, slot)
    if m == "mov mov mov jmp":
        return _indexed(s, slot)
    if m == "mov mov mov mov mov jmp":
        return _global(s, slot)
    if m == ("push mov cmp jne mov mov push call mov add mov mov push mov call "
             "mov mov mov push call mov mov pop jmp"):
        return _lazy(s, slot)
