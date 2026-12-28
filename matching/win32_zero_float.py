"""VC71 zero-valued float arguments and ordered initialization candidates."""
from dataclasses import dataclass

from matching.win32_dispatch import _field, _pad, _table


@dataclass(frozen=True)
class ZeroFloat:
    slots: tuple = ()
    stores: tuple = ()

    def source(self):
        if self.slots:
            if (len(set(self.slots)) != 3 or len(self.slots) != 3 or self.stores
                    or any(x % 4 or not 0 <= x <= 1024 for x in self.slots)):
                raise ValueError("invalid virtual slots")
            a, b, c = (x // 4 for x in self.slots)
            table = _table({a: "void attach(int)", b: "void set(int,const float &,int)",
                            c: "void enable(int)"}).replace("struct Target", "struct Self")
            return (table.replace("};", "void init(); int run(int); };")
                    + "int Self::run(int x) {\n"
                    "    init(); attach(x); set(x,0.0f,0); enable(1);\n"
                    "    return 1;\n}\n")
        fields = {}
        body = []
        for off, ty, value in self.stores:
            if ty != fields.setdefault(off, ty) or ty not in ("float", "unsigned", "char", "unsigned short"):
                raise ValueError("inconsistent field")
            body.append(f"    m{off} = {value};")
        lines = ['extern "C" const char table[];', "struct Self {", "    const char *volatile vt;"]
        pos = 4
        for off, ty in sorted(fields.items()):
            width = {"char": 1, "unsigned short": 2}.get(ty, 4)
            if off < pos or off > 65536 or off % width:
                raise ValueError("invalid layout")
            # Volatile enforces store order without asserting original qualifiers.
            lines.append(f"    {_pad(off-pos, 'gap'+str(pos))}volatile {ty} m{off};")
            pos = off + width
        lines.extend(["    void base(); Self *run();", "};", "Self *Self::run() {",
                      "    base(); vt = table;", *body, "    return this;", "}"])
        return "\n".join(lines) + "\n"


def _forward(s):
    if (len(s) != 26 or s[-1].op_str != "4" or s[9].mnemonic != "xorps"
            or s[9].op_str != "xmm0, xmm0" or s[12].mnemonic != "lea"
            or s[12].op_str != "eax, [esp + 0x10]"
            or s[16].mnemonic != "movss" or s[16].op_str != "dword ptr [esp + 0x18], xmm0"
            or [j for j, i in enumerate(s) if i.mnemonic == "call"] != [3, 8, 17, 21]
            or s[3].operands[0].type != 2):
        return
    slots = tuple(_field(s[j], 0, base) for j, base in ((8, "eax"), (17, "edx"), (21, "edx")))
    if None not in slots and len(set(slots)) == 3 and max(slots) <= 1024:
        return ZeroFloat(slots), {"?init@Self@@QAEXXZ": s[3].operands[0].imm}


def identify(s):
    if len(s) < 9 or s[-1].mnemonic != "ret" or not any(i.mnemonic == "xorps" for i in s):
        return
    if s[-1].op_str:
        return _forward(s)
    if (s[2].mnemonic != "call" or s[2].operands[0].type != 2
            or s[-3].op_str != "eax, esi" or s[-2].op_str != "esi"):
        return
    table = None
    stores = []
    zero = set()
    for i in s[3:-3]:
        if i.mnemonic == "xorps" and i.op_str == "xmm0, xmm0":
            zero.add("xmm0")
            continue
        if i.mnemonic == "xor" and i.op_str == "eax, eax":
            zero.update(("eax", "ax", "al"))
            continue
        if i.mnemonic not in ("mov", "movss"):
            return
        dst, src = i.operands
        if (dst.type != 3 or dst.mem.segment or dst.mem.index
                or i.reg_name(dst.mem.base) != "esi" or dst.size not in (1, 2, 4)):
            return
        off = dst.mem.disp
        if not off and table is None and not stores and src.type == 2 and dst.size == 4:
            table = src.imm
            continue
        if src.type == 1 and i.reg_name(src.reg) in zero:
            value = 0
        elif src.type == 2:
            value = src.imm
        else:
            return
        ty = "float" if i.mnemonic == "movss" else {1: "char", 2: "unsigned short", 4: "unsigned"}[dst.size]
        stores.append((off, ty, value))
    if table and any(ty == "float" for _, ty, _ in stores):
        return ZeroFloat(stores=tuple(stores)), {"?base@Self@@QAEXXZ": s[2].operands[0].imm,
                                                 "_table": table}
