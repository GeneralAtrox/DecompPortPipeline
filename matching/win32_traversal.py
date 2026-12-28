"""VC71 candidates for sentinel iterators and forwarding four float outputs.

Each candidate still requires a complete linked-body comparison.
"""
from matching.win32_tree import _node


def iterator_step(s):
    if not 25 <= len(s) <= 42 or s[0].op_str != "eax, dword ptr [ecx]":
        return
    if s[1].mnemonic != "cmp" or s[2].mnemonic not in ("je", "jne"):
        return
    backwards = s[2].mnemonic == "je"
    tests = [i for i in s if i.mnemonic == "cmp" and i.operands[0].type == 3
             and i.operands[0].size == 1]
    if len(tests) != 6 + backwards or s[1] != tests[0]:
        return
    nil = tests[0].operands[0].mem.disp
    if not 12 <= nil <= 0x100000:
        return
    parent_side = "edx, dword ptr [eax]" if backwards else "edx, dword ptr [eax + 8]"
    if not any(i.mnemonic == "cmp" and i.op_str == parent_side for i in s):
        return
    for index, i in enumerate(tests):
        field, zero = i.operands
        if i.reg_name(field.mem.base) != ("edx" if index == 1 else "eax"):
            return
        if (field.mem.disp != nil or field.mem.index or field.mem.segment
                or zero.type != 2 or zero.imm):
            return
    side, other = ("left", "right") if backwards else ("right", "left")
    sentinel = "{ p=p->right; return; }" if backwards else "return;"
    finish = "if (!q->nil) p=q;" if backwards else "p=q;"
    src = _node(nil) + f"""struct Self {{ Node *p; void run(); }};
void Self::run() {{
    if (p->nil) {sentinel}
    if (!p->{side}->nil) {{
        Node *q=p->{side};
        while (!q->{other}->nil) q=q->{other};
        p=q;
    }} else {{
        Node *q=p->parent;
        while (!q->nil && p==q->{side}) {{ p=q; q=q->parent; }}
        {finish}
    }}
}}
"""
    return ("previous" if backwards else "next"), src, {}


_FORWARD = ("sub push push mov lea push lea push lea push lea push mov call mov mov "
            "call mov mov neg sbb add push mov push mov push push push mov call mov "
            "call pop pop add ret")
_CALLS = {13: "?read@Self@@QAEXPAM000@Z", 16: "?query@Self@@QAEHXZ",
          30: "?put@Target@@QAEXMMMMH@Z", 32: "?finish@Self@@QAEXXZ"}


def forward_outputs(s):
    if " ".join(i.mnemonic for i in s) != _FORWARD:
        return
    if any(s[j].operands[0].type != 2 for j in _CALLS):
        return
    slot = s[14].operands[1]
    if (slot.type != 3 or slot.mem.index or slot.mem.segment or
            s[14].reg_name(slot.mem.base) != "esi" or not 0 < slot.mem.disp <= 0x100000
            or slot.mem.disp % 4):
        return
    for j in range(4):
        i = s[4 + 2*j]
        mem = i.operands[1].mem
        if i.reg_name(mem.base) != "esp" or mem.index or mem.disp != 8*(j+1):
            return
    src = f"""struct Target {{ void put(float,float,float,float,int); }};
struct Self {{
    char pad[{slot.mem.disp}];
    Target *target;
    void read(float*,float*,float*,float*);
    int query();
    void finish();
    void run();
}};
void Self::run() {{
    float a,b,c,d;
    read(&a,&b,&c,&d);
    Target *sink=target;
    sink->put(a,b,c,d,!query());
    finish();
}}
"""
    return "outputs", src, {name: s[j].operands[0].imm for j, name in _CALLS.items()}
