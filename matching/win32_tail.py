"""Candidate VC7 tail transfers with adjusted or indirect receivers."""
from matching.win32_flow import render_tail, virtual_tail


def _ptr(i, op):
    if op.type != 3 or op.size != 4 or op.mem.segment or op.mem.index:
        return None
    return i.reg_name(op.mem.base), op.mem.disp


def tail_source(seq):
    if not seq or any(a.address + a.size != b.address for a, b in zip(seq, seq[1:])):
        return None
    jump = seq[-1]
    if jump.mnemonic != "jmp":
        return None
    ptr = _ptr(jump, jump.operands[0])
    if not ptr:
        return None
    base, disp = ptr
    if len(seq) == 1:
        if base == "ecx":
            return ("typedef unsigned U; typedef U (__cdecl *Callback)();\n"
                    "struct Self { U run(); };\n"
                    f"U Self::run() {{ return (*(Callback *)((char *)this + ({disp})))(); }}\n")
        if not base:
            name = f"g_{disp & 0xffffffff:08x}"
            return (f'extern "C" unsigned (__cdecl *{name})();\n'
                    f"unsigned run() {{ return {name}(); }}\n")
        return None
    if base not in ("eax", "edx") or disp % 4 or not 0 <= disp < 4096:
        return None
    first = seq[0]
    if first.mnemonic != "mov":
        return None
    dest, src = first.operands
    if dest.type != 1 or dest.size != 4:
        return None
    if len(seq) == 3 and seq[1].mnemonic == "add":
        reg, imm = seq[1].operands
        if reg.type != 1 or seq[1].reg_name(reg.reg) != "ecx" or imm.type != 2:
            return None
        if first.reg_name(dest.reg) != base or _ptr(first, src) != ("ecx", imm.imm):
            return None
        return render_tail(((), disp // 4)).replace("(char *)this;", f"(char *)this + ({imm.imm});")
    if first.reg_name(dest.reg) == "ecx" and _ptr(first, src) and not src.mem.base:
        dispatch = virtual_tail(seq[1:])
        if not dispatch:
            return None
        name = f"g_{src.mem.disp & 0xffffffff:08x}"
        return f'extern "C" char *{name};\n' + render_tail(dispatch).replace("(char *)this;", name + ";")
    offsets = []
    receiver = "ecx"
    for i in seq[:-2]:
        if i.mnemonic != "mov":
            return None
        dst, field = i.operands
        ptr = _ptr(i, field)
        if not ptr or ptr[0] != receiver or dst.type != 1 or dst.size != 4:
            return None
        receiver = i.reg_name(dst.reg)
        if receiver not in ("eax", "ecx", "edx"):
            return None
        offsets.append(ptr[1])
    dispatch = virtual_tail(seq[-2:])
    if receiver == "ecx" and dispatch:
        return render_tail((offsets, dispatch[1]))
    return None


def short_member(seq):
    """Return variant, source, external addresses and explicit tail symbols."""
    if not seq or any(a.address + a.size != b.address for a, b in zip(seq, seq[1:])):
        return None
    ops = tuple(i.mnemonic for i in seq)
    first, last = seq[0], seq[-1]
    if ops == ("jmp",) and first.operands[0].type == 2:
        source = 'extern "C" void forward();\nextern "C" void run() { forward(); }\n'
        return "jump", source, {"_forward": first.operands[0].imm}, ("_forward",)
    if last.mnemonic != "ret":
        return None
    pop = last.operands[0].imm if last.operands else 0
    if pop not in (0, 4, 8, 12, 16):
        return None
    args = ", ".join(f"int a{i}" for i in range(pop // 4))
    passed = ", ".join(f"a{i}" for i in range(pop // 4))
    if pop and ops not in (("mov", "test", "je", "jmp", "ret"),
                            ("xor", "cmp", "sete", "ret"), ("xor", "cmp", "setne", "ret")):
        return None
    if ops == ("or", "ret") and first.op_str == "eax, 0xffffffff":
        return "constant", 'extern "C" int run() { return -1; }\n', {}, ()
    if (ops == ("push", "mov", "call", "ret") and first.op_str == "ecx"
            and seq[1].op_str.startswith("ecx, ")
            and seq[2].operands[0].type == 2):
        src = "struct Target { void act(void*); };\n"
        if seq[1].op_str == "ecx, edx":
            src += 'extern "C" void __fastcall run(void *p, Target *r) { r->act(p); }\n'
        elif seq[1].operands[1].type == 2:
            receiver = seq[1].operands[1].imm
            src += ("struct Self { void run(); };\n"
                    f"void Self::run() {{ ((Target*){receiver:#x}u)->act(this); }}\n")
        else:
            field = _ptr(seq[1], seq[1].operands[1])
            if not field or field[0] != "ecx" or not 0 < field[1] <= 65536 or field[1] % 4:
                return None
            src += (f"struct Self {{ char gap[{field[1]}]; Target *child; void run(); }};\n"
                    "void Self::run() { child->act(this); }\n")
        return "receiver", src, {"?act@Target@@QAEXPAX@Z": seq[2].operands[0].imm}, ()
    if (ops == ("mov", "test", "je", "jmp", "ret") and first.op_str.startswith("ecx, ")
            and seq[1].op_str == "ecx, ecx" and seq[2].operands[0].imm == last.address
            and seq[3].operands[0].type == 2):
        field = _ptr(first, first.operands[1])
        if field is None or field[0] != "ecx" or not 0 <= field[1] <= 65536 or field[1] % 4:
            return None
        pad = f"char gap[{field[1]}]; " if field[1] else ""
        src = (f"struct Target {{ void act({args}); }};\n"
               f"struct Self {{ {pad}Target *child; void run({args}); }};\n"
               f"void Self::run({args}) {{ if (child) child->act({passed}); }}\n")
        name = "?act@Target@@QAEX" + ("H" * (pop // 4) + "@Z" if pop else "XZ")
        return "guarded", src, {name: seq[3].operands[0].imm}, (name,)
    if (ops in (("xor", "cmp", "sete", "ret"), ("xor", "cmp", "setne", "ret"))
            and first.op_str == "eax, eax" and seq[2].op_str == "al"):
        left, right = seq[1].operands
        if (left.type != 3 or left.mem.segment or left.mem.index
                or seq[1].reg_name(left.mem.base) != "ecx" or left.size not in (1, 2, 4)):
            return None
        off = left.mem.disp
        if not 0 <= off <= 65536 or off % left.size:
            return None
        pad = f"char gap[{off}]; " if off else ""
        kind = {1: "unsigned char", 2: "unsigned short", 4: "unsigned"}[left.size]
        if right.type == 2:
            value = right.imm & ((1 << (8 * left.size)) - 1)
        elif right.type == 1 and seq[1].reg_name(right.reg) == {1: "al", 2: "ax", 4: "eax"}[left.size]:
            value = 0
        else:
            return None
        op = "==" if ops[2] == "sete" else "!="
        src = (f"struct Self {{ {pad}{kind} field; int run({args}); }};\n"
               f"int Self::run({args}) {{ return field {op} {value}u; }}\n")
        return "predicate", src, {}, ()
    return None
