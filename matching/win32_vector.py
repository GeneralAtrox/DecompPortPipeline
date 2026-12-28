"""Reconstruct VC71 vector operations. Always require full linked-code equality."""
from dataclasses import dataclass


def element_size(seq):
    """Estimate the divisor from a signed pointer difference and its shift."""
    strides = []
    for i, ins in enumerate(seq):
        if ins.mnemonic != "sar":
            continue
        if ins.operands[1].type != 2 or not 0 <= ins.operands[1].imm <= 30:
            return None
        shift = ins.operands[1].imm
        j = i-1
        if j >= 0 and seq[j].mnemonic == "add" and seq[j].op_str.startswith("edx, "):
            j -= 1
        if j > 0 and seq[j].mnemonic == "imul":
            mov = seq[j-1]
            if (mov.mnemonic != "mov" or not mov.op_str.startswith("eax, ")
                    or mov.operands[1].type != 2 or len(seq[j].operands) != 1):
                return None
            multiplier = mov.operands[1].imm & 0xffffffff
            if not multiplier:
                return None
            stride = ((1 << (32+shift)) + multiplier//2)//multiplier
            if abs(stride*multiplier - (1 << (32+shift))) >= stride:
                return None
        else:
            stride = 1 << shift
        strides.append(stride)
    return strides[0] if len(set(strides)) == 1 and 0 < strides[0] <= 65536 else None


_HEADER = """
struct Iter { T *p; Iter(T *v):p(v){} };
struct Self;
extern "C" void fill(T*,U,T*,Self*,T*);
struct Self {
    U pad;
    T *first,*last,*limit;
    Iter begin() { return Iter(first); }
    Iter end() { return Iter(last); }
    U size() { return !first ? 0 : last-first; }
    U capacity() { return !first ? 0 : limit-first; }
    void insert(Iter,U,T*);
    Iter erase(Iter,Iter);
    Iter single(Iter,T*);
"""


@dataclass(frozen=True)
class VectorOp:
    kind: str
    stride: int
    helpers: tuple[int, ...]
    checked: bool = False
    offset: int = 0
    fields: str = ""

    def source(self):
        if not 0 < self.stride <= 65536 or not 0 <= self.offset <= 0x100000 or self.offset % 4:
            raise ValueError("invalid vector layout")
        scalar = self.stride == 4
        element = "typedef U T;" if scalar else f"struct T {{ char bytes[{self.stride}]; }};"
        arg = "PAI" if scalar else "PAUT@@"
        insert = f"?insert@Self@@QAEXUIter@@I{arg}@Z"
        single = f"?single@Self@@QAE?AUIter@@U2@{arg}@Z"
        names = []
        if self.kind == "size":
            sig = "U run()"
            body = "    return size();"
        elif self.kind == "insert":
            sig = "Iter run(Iter pos,T *p)"
            body = """    U index=size()==0 ? 0 : pos.p-first;
    insert(pos,1,p);
    return Iter(first+index);"""
            names = [insert]
        elif self.kind == "resize":
            sig = "void run(U n,T value)"
            body = """    if (size()<n) insert(end(),n-size(),&value);
    else if (n<size()) erase(Iter(begin().p+n),end());"""
            names = [insert, "?erase@Self@@QAE?AUIter@@U2@0@Z"]
        elif self.kind in ("fill", "append", "single", "member"):
            # Volatile only qualifies the parameter slot, forcing two distinct
            # loads of the repeated argument in the five-argument fill call.
            param = {"fill": "T *volatile p", "member": "T p"}.get(self.kind, "T *p")
            sig = f"void run({param})"
            copy = "if (d) " if self.checked else ""
            copy += "*d=p;" if self.kind == "member" else "*d=*p;"
            if self.fields:
                if self.kind != "append" or self.stride != 16 or self.fields not in ("ordered", "reset"):
                    raise ValueError("invalid field copy")
                element = "struct T { U a,b,c,d; };"
                middle = "d->b=p->b; d->c=p->c; d->d=p->d;"
                order = ("d->b=0; d->c=0; "+middle+" d->a=p->a;" if self.fields == "reset"
                         else "d->a=p->a; "+middle)
                copy = copy.replace("*d=*p;", "{ "+order+" }")
            if self.kind == "fill":
                copy = "fill(d,1,p,this,p);"
                names.append("_fill")
            if self.kind in ("fill", "single"):
                slow = "single(end(),p);"
                names.append(single)
            else:
                slow = "insert(end(),1,&p);" if self.kind == "member" else "insert(end(),1,p);"
                names.append(insert)
            body = f"""    if (size()<capacity()) {{
        T *d=last;
        {copy}
        last=d+1;
    }} else {slow}"""
        else:
            raise ValueError("unknown operation")
        if self.checked and self.kind not in ("append", "single", "member"):
            raise ValueError("unexpected construction check")
        if len(names) != len(self.helpers) or not all(0 < x <= 0xffffffff for x in self.helpers):
            raise ValueError("invalid vector helpers")
        if self.offset and self.kind not in ("member", "size"):
            raise ValueError("unexpected member adjustment")
        start = "typedef unsigned U;\n"+element+_HEADER
        if self.offset and self.kind == "size":
            start = start.replace("    U pad;", f"    char pad[{4+self.offset}];")
        elif self.offset:
            start = start.replace("Self", "Vec")
            names = [x.replace("@Self@@", "@Vec@@") for x in names]
            start += f"""    __forceinline void append(T &p) {{
{body}
    }}
}};
struct Self {{
    char gap[{self.offset}];
    Vec items;
"""
            body = "    items.append(p);"
        source = start + "    "+sig+";\n};\n"+sig.replace("run", "Self::run")+" {\n"+body+"\n}\n"
        return source, dict(zip(names, self.helpers))


def vector_operation(seq):
    if not seq or seq[-1].mnemonic != "ret":
        return None
    ops = " ".join(i.mnemonic for i in seq)
    calls = [i.operands[0] for i in seq if i.mnemonic == "call"]
    if any(c.type != 2 for c in calls):
        return None
    targets = tuple(c.imm for c in calls)
    stride = element_size(seq)
    if not stride:
        return None
    if not targets and ops.startswith("mov test jne ret mov sub ") and not seq[-1].op_str:
        if seq[0].op_str.startswith("eax, dword ptr [ecx + ") and seq[0].operands[1].mem.disp >= 4:
            return VectorOp("size", stride, targets, offset=seq[0].operands[1].mem.disp-4)
    if (len(targets) == 1 and ops.startswith("push mov push push mov mov test je ")
            and seq[-1].op_str == "0xc" and ops.endswith("mov pop ret")):
        return VectorOp("insert", stride, targets)
    if (len(targets) == 2 and ops.startswith("mov test jne xor jmp mov sub sar ")
            and ops.endswith("call pop pop ret") and seq[-1].operands
            and seq[-1].operands[0].imm == 4+((stride+3)//4)*4):
        return VectorOp("resize", stride, targets)
    if seq[-1].op_str != "4" or "jae" not in ops:
        return None
    if (len(targets) == 2 and ops.startswith("push mov push mov test jne xor jmp ")
            and "push push push push push call" in ops):
        return VectorOp("fill", stride, targets)
    if len(targets) != 1:
        return None
    checked = any(i.mnemonic == "test" and i.op_str == "eax, eax" for i in seq)
    if ops.startswith("add push mov test jne xor jmp ") and seq[0].op_str.startswith("ecx, "):
        if seq[0].operands[1].type == 2:
            return VectorOp("member", stride, targets, checked, seq[0].operands[1].imm)
    if ops.startswith(("push mov test jne xor jmp ", "push mov push mov test jne xor jmp ")):
        if ops.endswith("mov lea push push push call pop ret"):
            return VectorOp("member", stride, targets, checked)
        kind = "append" if "push push push call" in ops else "single"
        fields = ""
        if kind == "append" and stride == 16 and not any(i.op_str == "edi" and i.mnemonic == "push" for i in seq):
            reset = any(i.mnemonic == "mov" and i.op_str == "dword ptr [eax + 4], 0" for i in seq)
            fields = "reset" if reset else "ordered"
        return VectorOp(kind, stride, targets, checked, fields=fields)
    return None
