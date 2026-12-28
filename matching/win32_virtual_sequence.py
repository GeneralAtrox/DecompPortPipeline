"""VC71 virtual call sequences. Require exact linked comparison for each probe."""
from dataclasses import dataclass

from matching.win32_dispatch import _field, _method, _pad, _table


def _self(slots, declarations):
    return _table(slots).replace("struct Target", "struct Self").replace("};", declarations + " };")


@dataclass(frozen=True)
class VirtualSequence:
    kind: str
    slot: int
    other: int = 0
    offset: int = 0

    def source(self):
        if any(n < 0 or n % 4 or n > 1024 for n in (self.slot, self.other)):
            raise ValueError("invalid virtual slot")
        if not 0 <= self.offset <= 65536 or self.offset % 4:
            raise ValueError("invalid member displacement")
        a, b = self.slot // 4, self.other // 4
        if self.kind == "drain" and a != b:
            return ("struct Node { ~Node(); };\n"
                    + _self({a: "Node *first()", b: "void remove(Node*)"}, "void run();")
                    + "void Self::run() {\n"
                    "    while (Node *p = first()) { remove(p); delete p; }\n"
                    "}\n")
        if self.kind == "equal":
            return (_self({a: "int key()"}, "int run(Self *);")
                    + "int Self::run(Self *x) { return x->key() == key(); }\n")
        if self.kind == "forward":
            return (_table({a: "void put(int)"}) + 'extern "C" int convert(int);\n'
                    + _method(_pad(self.offset) + "Target p; void use(int);",
                              "use(convert(x)); p.put(x);", "void", "int x"))
        if self.kind == "last" and a != b:
            return (_table({a: "int size()", b: "void set(int,int)"})
                    + _method(_pad(self.offset) + "Target *p;",
                              "if (p && p->size()>0) p->set(p->size()-1,x);", "void", "int x"))
        if self.kind == "lookup" and self.offset:
            return (_self({a: "int test(int)"}, "void apply(int,void*); void run(int,int);")
                    + f"struct Item {{ char bytes[{self.offset}]; }};\n"
                    + 'extern "C" Item items[];\n'
                    + "void Self::run(int x,int i) { if (test(i)) apply(x,&items[i]); }\n")
        raise ValueError("invalid virtual sequence")


def identify(s):
    if not 16 <= len(s) <= 30 or s[-1].mnemonic != "ret":
        return
    calls = [i for i in s if i.mnemonic == "call"]
    order = [i.operands[0].type for i in calls]
    slots = []
    for i in calls:
        if i.operands[0].type != 3:
            continue
        base = i.reg_name(i.operands[0].mem.base)
        slot = _field(i, 0, base)
        if base not in ("eax", "edx", "edi") or slot is None or slot > 1024:
            return
        slots.append(slot)
    direct = [i.operands[0].imm for i in calls if i.operands[0].type == 2]
    if order == [3, 3, 2, 2, 3] and not s[-1].op_str:
        if (slots[0] == slots[2] != slots[1] and s[-4].mnemonic == "jne"
                and any(i.mnemonic == "add" and i.op_str == "esp, 4" for i in s)):
            return VirtualSequence("drain", *slots[:2]), dict(zip(
                ("??1Node@@QAE@XZ", "??3@YAXPAX@Z"), direct))
    if s[-1].op_str == "4":
        if order == [3, 3] and slots[0] == slots[1] and s[-5].mnemonic == "sete":
            return VirtualSequence("equal", slots[0]), {}
        if order == [2, 2, 3] and len(s) == 17 and s[11].mnemonic == "lea":
            offset = _field(s[11], 1, "esi")
            if offset and s[6].op_str == "esp, 4" and s[6].mnemonic == "add":
                return VirtualSequence("forward", slots[0], offset=offset), dict(zip(
                    ("_convert", "?use@Self@@QAEXH@Z"), direct))
        if order == [3, 3, 3] and slots[0] == slots[1] != slots[2] and s[2].mnemonic == "cmp":
            offset = _field(s[2], 0, "esi")
            if offset and any(i.mnemonic == "sub" and i.op_str == "eax, 1" for i in s):
                return VirtualSequence("last", slots[0], slots[2], offset), {}
    if (order == [3, 2] and len(s) == 19 and s[-1].op_str == "8"
            and s[10].mnemonic == "shl" and s[11].mnemonic == "add"
            and all(i.op_str.startswith("esi, ") and i.operands[1].type == 2 for i in s[10:12])):
        shift = s[10].operands[1].imm
        if 2 <= shift <= 16:
            return VirtualSequence("lookup", slots[0], offset=1 << shift), {
                "_items": s[11].operands[1].imm, "?apply@Self@@QAEXHPAX@Z": direct[0]}
