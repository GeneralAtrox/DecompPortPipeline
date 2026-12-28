"""VC71 container cleanup candidates. Require full linked-code comparison."""
from dataclasses import dataclass

from matching.win32_dispatch import _field


DELETE = "??3@YAXPAX@Z"
FINISH = "?finish@Self@@QAEXXZ"


@dataclass(frozen=True)
class Cleanup:
    actions: tuple
    deleting: bool = False
    inside_loop: bool = False
    report_count: bool = False

    def source(self):
        if len(self.actions) == 1 and self.actions[0][0] == "erase":
            return _erase(self.actions[0][1], self.inside_loop, self.report_count)
        lines = ["""struct Vec {
    void *first,*last,*limit;
    void clear() {
        void *p=first;
        if (p) ::operator delete(p);
        limit=last=first=0;
    }
};
struct Member { void clean(); };
"""]
        fields = {}
        body = []
        for kind, n in self.actions:
            if kind in ("vec", "member"):
                if n in fields and fields[n] != kind:
                    raise ValueError("conflicting fields")
                fields[n] = kind
                op = "clear" if kind == "vec" else "clean"
                body.append(f"    f{n}.{op}();")
            elif kind == "header":
                lines.append(f'extern "C" unsigned header{n}[];')
                body.append(f"    head=header{n};")
            elif kind == "finish":
                body.append("    finish();")
            else:
                raise ValueError("unknown cleanup")
        lines.append("struct Self {\n    unsigned *head;")
        cursor = 4
        for off, kind in sorted(fields.items()):
            if off < cursor or off > 65536 or off % 4:
                raise ValueError("invalid field layout")
            if off > cursor:
                lines.append(f"    char gap{off}[{off-cursor}];")
            ty = "Vec" if kind == "vec" else "Member"
            lines.append(f"    {ty} f{off};")
            cursor = off + (12 if kind == "vec" else 1)
        result, args = ("Self *", "unsigned flags") if self.deleting else ("void", "")
        lines.extend(["    void finish();", f"    {result} run({args});", "};",
                      f"{result} Self::run({args}) {{", *body])
        if self.deleting:
            lines.extend(["    if (flags & 1) ::operator delete(this);", "    return this;"])
        return "\n".join(lines + ["}", ""])


def _erase(offset, inside_loop, report_count):
    if not 0 < offset <= 65536 or offset % 4:
        raise ValueError("invalid head")
    result = "unsigned" if report_count else "void"
    report = "end(0); return count;" if report_count else ""
    search = ("while (p!=stop) { if (p->value==x) {" if inside_loop else
              "while (p!=stop && p->value!=x) p=p->next;")
    advance = "break; } p=p->next; }" if inside_loop else ""
    return f"""struct Node {{ Node *next,*prev; int value; }};
struct Self {{
    char pad[{offset}];
    Node *volatile head;
    unsigned count;
    void end(int);
    {result} run(int);
}};
{result} Self::run(int x) {{
    Node *stop=head;
    Node *p=stop->next;
    {search}
    if (p!=head) {{
        p->prev->next=p->next;
        p->next->prev=p->prev;
        ::operator delete(p);
        --count;
    }}
    {advance}
    {report}
}}
"""


def identify(s, release):
    if len(s) < 10 or [i.op_str for i in s[:2]] != ["esi", "esi, ecx"]:
        return
    if s[-1].mnemonic not in ("ret", "jmp") or not any(
            i.mnemonic == "call" and i.operands[0].type == 2
            and i.operands[0].imm == release for i in s):
        return
    targets = {DELETE: release}
    if (len(s) > 12 and s[2].mnemonic == "mov" and s[2].op_str.startswith("ecx, dword ptr [esi + ")
            and s[3].op_str == "eax, dword ptr [ecx]" and s[-1].op_str == "4"):
        off = _field(s[2], 1, "esi")
        if off:
            report = s[12].mnemonic == "push" and s[12].op_str == "0"
            if report:
                calls = [i for i in s if i.mnemonic == "call"]
                if (len(calls) != 3 or any(i.operands[0].type != 2 for i in calls)
                        or calls[0].op_str != calls[2].op_str or calls[1].operands[0].imm != release):
                    return
                targets["?end@Self@@QAEXH@Z"] = calls[0].operands[0].imm
            inside = report or s[12].mnemonic == "pop"
            return Cleanup((("erase", off),), inside_loop=inside, report_count=report), targets, ()
        return
    actions, tails = [], ()
    deleting = False
    for j, ins in enumerate(s):
        if ins.mnemonic == "mov" and ins.op_str.startswith("dword ptr [esi], 0x"):
            n = sum(k == "header" for k, _ in actions)
            actions.append(("header", n))
            targets[f"_header{n}"] = ins.operands[1].imm
        elif ins.mnemonic in ("call", "jmp"):
            if ins.operands[0].type != 2:
                return
            addr = ins.operands[0].imm
            if ins.mnemonic == "jmp":
                if j != len(s)-1:
                    return
                tails = (FINISH,)
                name = FINISH
            elif addr == release:
                if s[j-1].op_str == "esi" and s[-1].op_str == "4":
                    deleting = True
                    continue
                offsets = [_field(i, 0, "esi") for i in s[j+2:j+7]
                           if i.mnemonic == "mov" and i.op_str.endswith(("], edi", "], 0"))]
                if (len(offsets) < 3 or not offsets[0]
                        or offsets[:3] != [offsets[0]+n for n in (0, 4, 8)]):
                    return
                actions.append(("vec", offsets[0]))
                continue
            elif s[j-1].op_str == "ecx, esi":
                name = FINISH
            else:
                # VC71 may schedule the receiver before unrelated stores.
                k = j-1
                while k > 0 and s[k].mnemonic == "mov" and s[k].op_str.startswith("dword ptr [esi"):
                    k -= 1
                if s[k].mnemonic != "lea" or not s[k].op_str.startswith("ecx, [esi + "):
                    return
                name = "?clean@Member@@QAEXXZ"
                off = _field(s[k], 1, "esi")
                if not off:
                    return
                actions.append(("member", off))
            if name == FINISH:
                actions.append(("finish", 0))
            if targets.setdefault(name, addr) != addr:
                return
    if any(k == "vec" for k, _ in actions):
        return Cleanup(tuple(actions), deleting), targets, tails
