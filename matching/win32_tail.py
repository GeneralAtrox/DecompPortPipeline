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
