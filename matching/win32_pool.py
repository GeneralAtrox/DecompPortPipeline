"""Recognize VC71 fixed-stride node pools. Require a linked body match."""
from operator import add, sub


def allocation_size(ops, count_register="ebx"):
    """Compute the multiplier and constant of the allocation request in count-register units."""
    regs = {count_register: (1, 0), None: (0, 0)}
    if not ops or ops[-1].mnemonic != "push" or ops[-1].operands[0].type != 1:
        return
    for i in ops[:-1]:
        if len(i.operands) != 2 or i.operands[0].type != 1:
            return
        dst, src = i.operands
        name = i.reg_name(dst.reg)
        if name not in ("eax", "ecx", "edx"):
            return
        if i.mnemonic == "lea" and src.type == 3 and not src.mem.segment:
            mem = src.mem
            base = regs.get(i.reg_name(mem.base) if mem.base else None)
            index = regs.get(i.reg_name(mem.index) if mem.index else None)
            if base is None or index is None:
                return
            value = (base[0] + index[0]*mem.scale, base[1] + index[1]*mem.scale + mem.disp)
        elif i.mnemonic == "shl" and src.type == 2 and name in regs and 0 <= src.imm < 32:
            value = tuple(x << src.imm for x in regs[name])
        elif i.mnemonic in ("mov", "add", "sub") and src.type in (1, 2):
            value = regs.get(i.reg_name(src.reg)) if src.type == 1 else (0, src.imm)
            if value is None:
                return
            if i.mnemonic != "mov":
                if name not in regs:
                    return
                value = tuple(map(add if i.mnemonic == "add" else sub, regs[name], value))
        else:
            return
        regs[name] = value
    return regs.get(ops[-1].op_str)


def node_pool(s):
    if not 45 <= len(s) <= 90 or s[-1].mnemonic != "ret" or s[-1].op_str != "4":
        return
    if s[5].mnemonic != "mov" or s[5].op_str != "ebx, dword ptr [esp + 0x10]":
        return
    calls = [j for j, i in enumerate(s) if i.mnemonic == "call"]
    if len(calls) != 3 or calls[0] != 4 or any(s[j].operands[0].type != 2 for j in calls):
        return
    size = allocation_size(s[6:calls[1]])
    if not size or size[1] != 4 or not 8 <= size[0] <= 65536 or size[0] % 4:
        return
    stride = size[0]
    if not any(i.mnemonic == "lea" and i.op_str == "edi, [eax + 4]"
               for i in s[calls[1]:calls[2]]):
        return
    if not _links(s[calls[2]+1:], stride):
        return
    names = ("?clear@Self@@QAEXXZ", "??2@YAPAXI@Z", "?grow@Self@@QAEXXZ")
    return pool_source(stride), {name: s[j].operands[0].imm for name, j in zip(names, calls)}


def _links(body, stride):
    for i, store in zip(body, body[1:]):
        if i.mnemonic != "lea" or store.mnemonic != "mov":
            continue
        mem = i.operands[1].mem
        if mem.disp != stride or mem.segment:
            continue
        if stride == 8:
            if (i.op_str == "ecx, [edi + eax*8 + 8]" and
                    store.op_str == "dword ptr [edi + eax*8], ecx"):
                return True
        elif (i.reg_name(mem.base) == "ecx" and not mem.index and
              i.reg_name(i.operands[0].reg) == "edx" and store.op_str == "dword ptr [ecx], edx"):
            return True
    return False


def pool_source(stride):
    if not 8 <= stride <= 65536 or stride % 4:
        raise ValueError("invalid node stride")
    return f"""struct Node {{
    Node *next;
    char payload[{stride-4}];
    Node() {{}}
    ~Node() {{}}
}};
struct Self {{
    int capacity, count;
    Node **items;
    Node *head;
    int spare, size;
    void clear();
    void grow();
    bool run(int);
}};
bool Self::run(int n) {{
    clear();
    Node *p=new Node[n];
    if (p) {{
        if (count==capacity) grow();
        items[count++]=p;
        head=p;
        size=n;
        int i;
        for (i=0; i<size-1; ++i) p[i].next=p+i+1;
        p[i].next=0;
    }}
    return p!=0;
}}
"""
