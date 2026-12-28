"""VC71 sentinel tree operations. Require linked-body verification for every draft."""


def _node(nil):
    if not 12 <= nil <= 0x100000:
        raise ValueError("invalid sentinel flag offset")
    gap = f"char payload[{nil-12}];" if nil > 12 else ""
    return f"struct Node {{ Node *left,*parent,*right; {gap} char nil; void drop(); }};\n"


def extreme(nil, side):
    if side not in ("left", "right"):
        raise ValueError("invalid direction")
    return _node(nil) + f"""extern "C" Node *run(Node *p) {{
    while (!p->{side}->nil) p=p->{side};
    return p;
}}
""", {}


def clear_tree(nil, entry, release, drops=()):
    """Emit right recursion, saving the left child before destroying the current node."""
    targets = {"?run@Self@@QAEXPAUNode@@@Z": entry, "_release": release}
    body = []
    if len(drops) > 8:
        raise ValueError("too many cleanup calls")
    for offset, target in drops:
        if not 0 <= offset < nil or offset % 4:
            raise ValueError("invalid cleanup offset")
        symbol = "?drop@Part@@QAEXXZ" if offset else "?drop@Node@@QAEXXZ"
        if targets.setdefault(symbol, target) != target:
            raise ValueError("inconsistent cleanup binding")
        expr = f"((Part*)((char*)p+{offset}))" if offset else "p"
        body.append(f"        {expr}->drop();")
    if len(drops) > 1 and [d[0] for d in reversed(drops)] == [12+4*i for i in range(len(drops))]:
        body = ["        Part *field0=(Part*)((char*)p+12);"]
        for i in range(1, len(drops)):
            body.append(f"        Part *field{i}=(Part*)((char*)field{i-1}+4);")
        body.extend(f"        field{i}->drop();" for i in reversed(range(len(drops))))
    return _clear_source(nil, "\n".join(body), "struct Part { void drop(); };"), targets


def _clear_source(nil, cleanup, declarations):
    return _node(nil) + declarations + """
extern "C" void release(void*);
struct Self { void run(Node*); };
void Self::run(Node *p) {
    for (Node *next=p; !p->nil; p=next) {
        run(next->right);
        next=next->left;
""" + cleanup + """
        release(p);
    }
}
"""


def _nested_clear(nil, offset, calls):
    text = len(calls) == 3
    if offset < 12 or offset % 4 or offset + (24 if text else 16) > nil:
        return None
    targets = {"?run@Self@@QAEXPAUNode@@@Z": calls[0][1], "_release": calls[-1][1]}
    if text:
        if calls[1][1] != calls[2][1]:
            return None
        decl = "struct Text { union {void *ptr; char buf[16];}; unsigned len,cap; };"
        code = f"""        Text *s=(Text*)((char*)p+{offset});
        if (s->cap>=16) release(s->ptr);
        s->cap=15;
        s->len=0;
        s->buf[s->len]=0;"""
    else:
        targets["?remove@Group@@QAEXI@Z"] = calls[1][1]
        targets["?drop@Group@@QAEXXZ"] = calls[2][1]
        decl = """struct Entry { int pad[3]; unsigned id; };
struct Group { int pad[2]; Entry **items; unsigned count;
    void remove(unsigned);
    void drop();
};"""
        code = f"""        Group *s=(Group*)((char*)p+{offset});
        while (s->count) s->remove((*s->items)->id);
        s->drop();"""
    return "clear", _clear_source(nil, code, decl), targets


def erase_range(nil, clear, erase):
    return _node(nil) + """struct Iter {
    Node *p;
    Iter(Node *x):p(x) {}
    Iter operator++(int) {
        Iter tmp=*this;
        if (!p->nil) {
            if (!p->right->nil) {
                p=p->right;
                while (!p->left->nil) p=p->left;
            } else {
                Node *up=p->parent;
                while (!up->nil && p==up->right) {
                    p=up;
                    up=up->parent;
                }
                p=up;
            }
        }
        return tmp;
    }
};
struct Self {
    int pad;
    Node *head;
    unsigned count;
    void clear(Node*);
    Iter erase(Iter);
    Iter run(Iter,Iter);
};
Iter Self::run(Iter first,Iter last) {
    if (first.p==head->left && last.p==head) {
        clear(head->parent);
        head->parent=head;
        count=0;
        head->left=head;
        head->right=head;
        return Iter(head->left);
    }
    while (first.p!=last.p) erase(first++);
    return first;
}
""", {"?clear@Self@@QAEXPAUNode@@@Z": clear, "?erase@Self@@QAE?AUIter@@U2@@Z": erase}


def _drops(seq):
    regs = {"edi": 0}
    drops = []
    for i in seq:
        if i.mnemonic == "lea":
            dest, src = i.operands
            base = i.reg_name(src.mem.base)
            if base not in regs or src.mem.index:
                return None
            regs[i.reg_name(dest.reg)] = regs[base] + src.mem.disp
        elif i.mnemonic == "mov" and i.op_str.startswith("ecx, "):
            if i.op_str[5:] not in regs:
                return None
            regs["ecx"] = regs[i.op_str[5:]]
        elif i.mnemonic == "call":
            if "ecx" not in regs:
                return None
            drops.append((regs.pop("ecx"), i.operands[0].imm))
    return drops


def tree_operation(seq):
    """Identify sentinel tests and bind helper destinations from decoded instructions."""
    if not seq or seq[-1].mnemonic != "ret":
        return None
    nils = set()
    calls = []
    for k, i in enumerate(seq):
        if i.mnemonic == "cmp" and i.op_str.startswith("byte ptr ["):
            mem, val = i.operands
            zero_bl = (k > 4 and val.type == 1 and i.reg_name(val.reg) == "bl"
                       and seq[4].mnemonic == "xor" and seq[4].op_str == "ebx, ebx")
            if not (zero_bl or (val.type == 2 and not val.imm)) or mem.mem.index or not mem.mem.base:
                return None
            nils.add(mem.mem.disp)
        elif i.mnemonic == "call":
            if i.operands[0].type != 2:
                return None
            calls.append((k, i.operands[0].imm))
    if len(nils) != 1:
        return None
    nil = nils.pop()
    if not 12 <= nil <= 0x100000:
        return None
    ops = " ".join(i.mnemonic for i in seq)
    if ops == "mov mov cmp jne lea mov mov cmp je ret":
        side = {"ecx, dword ptr [eax]": "left", "ecx, dword ptr [eax + 8]": "right"}.get(seq[1].op_str)
        if side and seq[6].op_str == seq[1].op_str:
            return side, *extreme(nil, side)
    if len(calls) < 2:
        return None
    first, last = calls[0][1], calls[-1][1]
    if first == seq[0].address and seq[-1].op_str == "4" and len(calls) in (3, 4):
        test = seq[calls[0][0]+1]
        if test.mnemonic == "cmp" and test.op_str.startswith("dword ptr ["):
            field, bound = test.operands
            base = test.reg_name(field.mem.base)
            if bound.type != 2 or field.mem.index:
                return None
            if len(calls) == 3 and base == "esi" and bound.imm == 16:
                return _nested_clear(nil, field.mem.disp-20, calls)
            if len(calls) == 4 and base == "ebx" and bound.imm == 0:
                return _nested_clear(nil, field.mem.disp-12, calls)
    if (first == seq[0].address and seq[-1].op_str == "4"
            and ops.startswith("push push push mov cmp mov mov jne")):
        drops = _drops(seq[calls[0][0]+1:calls[-1][0]])
        if drops is not None:
            return "clear", *clear_tree(nil, first, last, drops)
    if (len(calls) == 2 and seq[-1].op_str == "0xc"
            and ops.startswith("push mov push mov push mov mov cmp jne cmp jne")):
        return "range", *erase_range(nil, first, last)
    return None
