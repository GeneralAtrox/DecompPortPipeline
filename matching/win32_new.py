"""VC71 scalar new expressions with a single exception-only delete action."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Allocation:
    kind: str
    size: int
    bases: dict
    targets: dict
    handler: int
    info: int

    def source(self):
        n = self.size
        if not 0 < n <= 0x7fffffff:
            raise ValueError("invalid allocation")
        if self.kind == "replace":
            if n <= 4 or n % 4:
                raise ValueError("invalid polymorphic size")
            return _replace(n)
        part = f"struct Part {{ char data[{n}]; Part(); }};\n"
        if self.kind == "custom":
            part = (f"struct Part {{ char data[{n}]; Part();\n"
                    "    static void *operator new(unsigned);\n"
                    "    static void operator delete(void*);\n};\n")
        if self.kind == "derived":
            if n <= 4 or n % 4:
                raise ValueError("invalid final word")
            part = (f"struct Base {{ char data[{n-4}]; Base(); }};\n"
                    "struct Part : Base { int last; Part() { last=0; } };\n")
        if self.kind in ("factory", "derived", "custom"):
            return part + ("struct Self { Part *run(); };\n"
                           "Part *Self::run() { return new Part; }\n")
        if self.kind == "member":
            return part + ("struct Self { Part *item; Self(); };\n"
                           "Self::Self() { item=new Part; }\n")
        if self.kind in _FORWARD:
            args, ctor, values, _ = _FORWARD[self.kind]
            static = "static " if self.kind in ("cdecl", "ensure") else ""
            result = {"forward": "void", "ensure": "bool"}.get(self.kind, "Part *")
            decl = (f"struct Self;\nstruct Part {{ char data[{n}]; Part({ctor}); }};\n"
                    f"struct Self {{ {static}{result} run({args}); }};\n")
            action = f"new Part({values});"
            if self.kind == "ensure":
                decl += 'extern "C" Part *item;\n'
                action = f"if (!item) item={action} return true;"
            elif self.kind != "forward":
                action = "return " + action
            return decl + f"{result} Self::run({args}) {{ {action} }}\n"
        if self.kind in ("publish", "lazy"):
            statement = "if (!item) item=new Part;" if self.kind == "lazy" else "item=new Part;"
            return part + ('extern "C" Part *item;\nstruct Self { Part *run(); };\n'
                           f"Part *Self::run() {{ {statement} return item; }}\n")
        raise ValueError("unknown construction")


_FORWARD = {
    "forward": ("int a", "Self*,int", "this,a", "PAUSelf@@H"),
    "parent_arg": ("int a", "Self*,int", "this,a", "PAUSelf@@H"),
    "parent": ("", "Self*", "this", "PAUSelf@@"),
    "one": ("int a", "int", "a", "H"),
    "two": ("int a,int b", "int,int", "a,b", "HH"),
    "cdecl": ("int a", "int", "a", "H"),
    "ensure": ("int a", "int", "a", "H"),
}


def _replace(size):
    slots = "".join(f"    virtual void reserved{i}();\n" for i in range(13))
    return f"""extern "C" char message[];
extern "C" __declspec(dllimport) void __stdcall DebugBreak();
struct Notice {{ Notice(char*); }};
struct Part {{
{slots}    virtual void copy(Part*);
    virtual void close();
    virtual void reserved15();
    virtual void reserved16();
    virtual ~Part();
    Part();
    char data[{size-4}];
}};
struct Self {{ int pad; Part *old; void run(); }};
void Self::run() {{
    Part *p=new Part;
    if (!p) {{
        Notice((char*)message);
        DebugBreak();
    }}
    if (old) {{
        p->copy(old);
        old->close();
        delete old;
        old=0;
    }}
    old=p;
}}
"""


def delete_graph(address, h, data):
    def word(a):
        b = data(a, 4)
        if len(b) != 4:
            raise ValueError("short read")
        return int.from_bytes(b, "little")

    if data(h, 1) != b"\xb8" or data(h+5, 1) != b"\xe9":
        raise ValueError("invalid handler")
    info = word(h+1)
    if word(info) != 0x19930520 or word(info+4) != 1:
        raise ValueError("unexpected unwind states")
    tab = word(info+8)
    if tab+8 != info or word(tab) != 0xffffffff or word(tab+4) != h-11:
        raise ValueError("unexpected unwind map")
    if (data(h-11, 2) != b"\x8b\x45" or data(h-8, 2) != b"\x50\xe8"
            or data(h-2, 2) != b"\x59\xc3"):
        raise ValueError("expected delete action")
    targets = {"__except_list": 0, "___CxxFrameHandler": (h+10+word(h+6)) & 0xffffffff,
               "??3@YAXPAX@Z": (h-2+word(h-6)) & 0xffffffff}
    return {"body": address, ".text$x": h-11, ".xdata$x": tab}, targets, info


def identify(address, s, data, *, class_operators=()):
    """Propose a construction from the calls and stores. Require a full relink."""
    if len(s) < 12 or s[0].mnemonic != "push" or s[1].mnemonic != "push":
        raise ValueError("missing frame")
    def imm(i):
        if i.operands[0].type != 2:
            raise ValueError("expected immediate")
        return i.operands[0].imm & 0xffffffff

    h = imm(s[1])
    bases, targets, info = delete_graph(address, h, data)
    calls = [i for i in s if i.mnemonic == "call"]
    pushes = [i for i in s[5:] if i.mnemonic == "push" and i.operands[0].type == 2]
    if len(calls) < 2 or not pushes or pushes[0].address >= calls[0].address:
        raise ValueError("missing allocation")
    size = imm(pushes[0])
    targets["??2@YAPAXI@Z"] = imm(calls[0])
    ctor = "??0Part@@QAE@XZ"
    if len(calls) == 7:
        if len(pushes) != 3 or imm(pushes[-1]) != 1:
            raise ValueError("invalid release")
        slots = [i.operands[0] for i in calls[3:]]
        if (any(o.type != 3 or o.mem.index or o.mem.segment for o in slots)
                or slots[0].mem.base or [o.mem.disp for o in slots[1:]] != [52, 56, 68]):
            raise ValueError("invalid dispatch")
        targets["_message"] = imm(pushes[1])
        targets["??0Notice@@QAE@PAD@Z"] = imm(calls[2])
        targets["__imp__DebugBreak@0"] = slots[0].mem.disp & 0xffffffff
        kind = "replace"
    elif len(calls) == 2:
        stores = [i for i in s if i.mnemonic == "mov" and i.operands[0].type == 3
                  and not i.operands[0].mem.segment and "esp" not in i.op_str]
        if stores and not stores[0].operands[0].mem.base:
            targets["_item"] = stores[0].operands[0].mem.disp & 0xffffffff
            kind = {"cmp": "ensure", "mov": "lazy"}.get(s[6].mnemonic, "publish")
        elif stores and stores[0].op_str == "dword ptr [esi], eax":
            kind = "member"
        elif stores and stores[0].operands[0].mem.disp == size-4:
            kind = "derived"
            ctor = "??0Base@@QAE@XZ"
        elif not stores and s[-1].mnemonic == "ret":
            args = [i.op_str for i in s if i.mnemonic == "push"
                    and calls[0].address < i.address < calls[1].address]
            if args == ["ecx", "esi"]:
                kind = "forward"
                if any(i.op_str == "eax, eax" and i.mnemonic == "xor" for i in s):
                    kind = "parent_arg"
            else:
                kind = {(): "factory", ("esi",): "parent", ("ecx", "edx"): "two",
                        ("ecx",): "one" if s[-1].op_str == "4" else "cdecl"}.get(tuple(args))
                if not kind:
                    raise ValueError("unknown arguments")
        else:
            raise ValueError("unknown field store")
    else:
        raise ValueError("unsupported calls")
    if kind in _FORWARD:
        ctor = f"??0Part@@QAE@{_FORWARD[kind][3]}@Z"
    pair = targets["??2@YAPAXI@Z"], targets["??3@YAXPAX@Z"]
    if pair in class_operators:
        if kind != "factory":
            raise ValueError("unsupported custom construction")
        kind = "custom"
        targets["??2Part@@SAPAXI@Z"] = targets.pop("??2@YAPAXI@Z")
        targets["??3Part@@SAXPAX@Z"] = targets.pop("??3@YAXPAX@Z")
    targets[ctor] = imm(calls[1])
    return Allocation(kind, size, bases, targets, h, info)
