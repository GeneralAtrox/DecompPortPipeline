"""VC71 critical-section protected node pools. Verify all linked bytes separately."""
from dataclasses import dataclass

from matching.win32_pool import allocation_size


@dataclass(frozen=True)
class LockedPool:
    stride: int
    guard: int
    enter: int
    leave: int
    allocate: int
    ctor: int
    construct: int
    grow: int

    def targets(self):
        return {
            "_guard": self.guard, "__imp__EnterCriticalSection@4": self.enter,
            "__imp__LeaveCriticalSection@4": self.leave, "??2@YAPAXI@Z": self.allocate,
            "??0Node@@QAE@XZ": self.ctor, "??_H@YGXPAXIHP6EPAX0@Z@Z": self.construct,
            "?grow@Self@@QAEXXZ": self.grow,
        }

    def offsets(self):
        return {k: (0,) for k in self.targets()
                if k.startswith(("__imp__", "??0Node", "_guard"))}

    def source(self):
        if not 8 <= self.stride <= 65536 or self.stride % 4:
            raise ValueError("invalid pool stride")
        return f"""extern "C" __declspec(dllimport) void __stdcall EnterCriticalSection(void *);
extern "C" __declspec(dllimport) void __stdcall LeaveCriticalSection(void *);
extern "C" char guard;
struct Node {{
    Node *next;
    char payload[{self.stride-4}];
    Node();
    ~Node() {{}}
}};
struct Self {{
    int capacity, count;
    Node **items;
    Node *head;
    int used, size;
    void grow();
    Node *run();
}};
Node *Self::run() {{
    EnterCriticalSection(&guard);
    Node *result=0;
    if (!head) {{
        Node *p=new Node[size];
        if (p) {{
            if (count==capacity) grow();
            items[count++]=p;
            head=p;
            int i;
            for (i=0; i<size-1; ++i) p[i].next=p+i+1;
            p[i].next=0;
        }}
    }}
    if (head) {{
        result=head;
        head=head->next;
        ++used;
    }}
    LeaveCriticalSection(&guard);
    return result;
}}
"""


def _import(ins, imports, name):
    op = ins.operands[0]
    if op.type == 3 and not (op.mem.base or op.mem.index or op.mem.segment):
        addr = op.mem.disp & 0xffffffff
        if imports.get(addr) == name:
            return addr


def identify(s, imports):
    """Require a paired imported lock, consistent guard, array cookie and stride."""
    if not 50 <= len(s) <= 100 or s[-1].mnemonic != "ret" or s[-1].op_str:
        return
    calls = [j for j, i in enumerate(s) if i.mnemonic == "call"]
    if len(calls) != 5 or calls[0] != 4:
        return
    start, alloc, construct, grow, end = calls
    if alloc < 11 or construct != alloc + 11 or any(
            s[j].operands[0].type != 2 for j in (alloc, construct, grow)):
        return
    enter = _import(s[start], imports, "EnterCriticalSection")
    leave = _import(s[end], imports, "LeaveCriticalSection")
    if not enter or not leave or s[9].mnemonic != "mov":
        return
    count = s[9].op_str.split(",")[0]
    if count not in ("edi", "ebx") or s[9].op_str != count + ", dword ptr [esi + 0x14]":
        return
    if any(s[j].mnemonic != "push" or s[j].operands[0].type != 2
           for j in (2, end-1, alloc+5, alloc+8)):
        return
    guard = s[2].operands[0].imm
    stride = s[alloc+8].operands[0].imm
    if (not guard or guard != s[end-1].operands[0].imm
            or not 8 <= stride <= 65536 or stride % 4
            or allocation_size(s[10:alloc], count) != (stride, 4)):
        return
    return LockedPool(stride, guard, enter, leave,
                      *(s[j].operands[0].imm for j in (alloc, alloc+5, construct, grow)))
