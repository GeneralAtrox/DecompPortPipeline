"""VC71 candidates for vector insertion following inline construction."""
from dataclasses import dataclass

from matching.win32_vector import _HEADER


@dataclass(frozen=True)
class ItemAppend:
    kind: int
    scalar: str
    offset: int

    def source(self):
        if (self.scalar not in ("int", "float", "unsigned char")
                or not 0 <= self.kind <= 0x7fffffff
                or not 0 < self.offset <= 65536 or self.offset % 4):
            raise ValueError("invalid item layout")
        return f"""typedef unsigned U;
struct Base {{ U head; char pad[12]; Base(); }};
extern "C" U header[];
struct Item: Base {{
    static void *operator new(unsigned);
    int kind;
    {self.scalar} value;
    Item({self.scalar} a) {{ head=(U)header; kind={self.kind}; value=a; }}
}};
typedef Item* T;
""" + _HEADER.replace("Self", "Vec") + f"""
    void append(T p) {{
        if (size()<capacity()) {{
            T *d=last;
            *d=p;
            last=d+1;
        }} else insert(end(),1,&p);
    }}
}};
struct Self {{ char gap[{self.offset}]; Vec vec; void run({self.scalar}); }};
void Self::run({self.scalar} a) {{ vec.append(new Item(a)); }}
"""


def identify(seq):
    if len(seq) != 54 or seq[-1].mnemonic != "ret" or seq[-1].op_str != "4":
        return
    if [i.mnemonic for i in seq[:6]] != ["push"]*4 + ["mov", "call"]:
        return
    calls = [i for i in seq if i.mnemonic == "call"]
    if len(calls) != 3 or any(i.operands[0].type != 2 for i in calls):
        return
    if (seq[3].op_str != "0x18" or seq[13].mnemonic != "mov"
            or not seq[13].op_str.startswith("dword ptr [esi], 0x")
            or seq[14].mnemonic != "mov" or seq[14].operands[1].type != 2
            or not seq[14].op_str.startswith("dword ptr [esi + 0x10], ")
            or seq[21].mnemonic != "lea" or not seq[21].op_str.startswith("ecx, [edi + ")):
        return
    scalar = {"eax": "int", "xmm0": "float", "al": "unsigned char"}.get(
        seq[12].op_str.split(",")[0])
    if scalar is None:
        return
    model = ItemAppend(seq[14].operands[1].imm, scalar, seq[21].operands[1].mem.disp)
    return model, {
        "_header": seq[13].operands[1].imm,
        "??2Item@@SAPAXI@Z": calls[0].operands[0].imm,
        "??0Base@@QAE@XZ": calls[1].operands[0].imm,
        "?insert@Vec@@QAEXUIter@@IPAPAUItem@@@Z": calls[2].operands[0].imm,
    }
