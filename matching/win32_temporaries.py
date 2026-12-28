"""VC71 candidates for passing local objects to direct and virtual methods."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Cleanup:
    bases: dict
    targets: dict
    handler: int
    info: int
    destructors: tuple


def cleanup_graph(address, handler, data):
    """Decode one or two consecutive unwind states and their cleanup jumps."""
    def word(a):
        raw = data(a, 4)
        if len(raw) != 4:
            raise ValueError("short read")
        return int.from_bytes(raw, "little")

    h = handler
    if data(h, 1) != b"\xb8" or data(h + 5, 1) != b"\xe9":
        raise ValueError("invalid handler")
    info = word(h + 1)
    count = word(info + 4)
    if word(info) != 0x19930520 or count not in (1, 2):
        raise ValueError("invalid state count")
    tab = word(info + 8)
    if tab + count * 8 != info:
        raise ValueError("invalid map extent")
    dtors = []
    start = h - count * 8
    for i in range(count):
        row, thunk = tab + i * 8, start + i * 8
        if word(row) != ((i - 1) & 0xffffffff) or word(row + 4) != thunk:
            raise ValueError("invalid state transition")
        if data(thunk, 2) != b"\x8d\x4d" or data(thunk + 3, 1) != b"\xe9":
            raise ValueError("unexpected cleanup thunk")
        dtors.append((thunk + 8 + word(thunk + 4)) & 0xffffffff)
    bases = {"body": address, ".text$x": start, ".xdata$x": tab}
    targets = {"__except_list": 0, "___CxxFrameHandler": (h + 10 + word(h + 6)) & 0xffffffff}
    return Cleanup(bases, targets, h, info, tuple(dtors))


def temporary(name, head, reset, value):
    return f"""struct {name} {{
    char *head;
    {value} *value;
    {name}({value} *p) {{ head={head}; value=p; }}
    ~{name}() {{ head={reset}; }}
}};
"""


def render(kind, offset=0):
    if kind == "pair":
        return """struct Part { char storage[12]; Part(int,int); ~Part(); };
struct Self { bool act(Part*); bool run(int,int); };
bool Self::run(int a, int b) {
    Part t(a,b);
    return act(&t);
}
"""
    text = 'extern "C" char table[], reset[], other[], release[];\n'
    arg = "IO *p"
    if kind == "empty":
        arg = ""
        text += "struct Part { char *head; Part(){head=table;} ~Part(){head=reset;} };\n"
    else:
        text += temporary("Part", "table", "reset", "void")
    fields = ""
    if kind in ("nested", "prepare", "empty"):
        if not 0 < offset <= 65536 or offset % 4:
            raise ValueError("invalid member displacement")
        fields = f"char gap[{offset}]; Member m;"
    if kind in ("nested", "empty"):
        text += temporary("Wrap", "other", "release", "Part")
        text += "struct Member { void use(Wrap*); };\nstruct IO;\n"
        action = "m.use(&Wrap(&Part(p)));" if arg else "m.use(&Wrap(&Part()));"
    elif kind == "direct":
        text += "struct IO;\n"
        fields = "void use(Part*);"
        action = "use(&Part(p));"
    elif kind in ("prepare", "send"):
        text += """struct IO {
    virtual void a(); virtual void b(); virtual void c(); virtual int get();
    virtual void d(); virtual void e(); virtual void f(); virtual void g(); virtual void h();
    virtual void send(Part*);
};
"""
        action = "Part t(this);\n    p->send(&t);"
        if kind == "prepare":
            text += "struct Member { void set(int); };\n"
            action = "m.set(p->get());\n    " + action
    else:
        raise ValueError("unknown call sequence")
    return text + (f"struct Self {{ {fields} void run({arg}); }};\n"
                   f"void Self::run({arg}) {{\n    {action}\n}}\n")


def identify(address, s, data):
    """Find candidate temporary operations. Full linked equality is mandatory."""
    def imm(i, pos=0):
        if len(i.operands) <= pos or i.operands[pos].type != 2:
            raise ValueError("expected immediate")
        return i.operands[pos].imm & 0xffffffff

    if len(s) < 10 or [i.mnemonic for i in s[:2]] != ["push", "push"] or s[-1].mnemonic != "ret":
        raise ValueError("unexpected frame")
    graph = cleanup_graph(address, imm(s[1]), data)
    calls = [i for i in s if i.mnemonic == "call"]
    kinds = tuple(i.operands[0].type for i in calls)
    stores = [i for i in s if i.mnemonic == "mov" and i.operands[0].type == 3
              and i.operands[1].type == 2 and 0x10000 <= imm(i, 1) < 0x80000000]
    targets = graph.targets
    offset = 0
    if (kinds == (2, 2, 2) and not stores and graph.destructors == (imm(calls[2]),)
            and s[-1].op_str == "8" and s[5].op_str == "esp, 0xc"):
        targets.update({"??0Part@@QAE@HH@Z": imm(calls[0]),
                        "?act@Self@@QAE_NPAUPart@@@Z": imm(calls[1]),
                        "??1Part@@QAE@XZ": imm(calls[2])})
        return "pair", render("pair"), graph
    if len(stores) != len(graph.destructors):
        raise ValueError("missing table store")
    for i, addr in enumerate(graph.destructors):
        if data(addr, 2) != b"\xc7\x01" or data(addr + 6, 1) != b"\xc3":
            raise ValueError("unexpected destructor")
        graph.bases[("destructor", "outer_destructor")[i]] = addr
        targets[("_reset", "_release")[i]] = int.from_bytes(data(addr + 2, 4), "little")
        targets[("_table", "_other")[i]] = imm(stores[i], 1)
    if kinds == (2,):
        if len(stores) == 2:
            kind = "nested" if s[-1].operands else "empty"
            adds = [i for i in s if i.mnemonic == "add" and i.op_str.startswith("ecx, ")]
            if len(adds) != 1:
                raise ValueError("missing member")
            offset = imm(adds[0], 1)
            targets["?use@Member@@QAEXPAUWrap@@@Z"] = imm(calls[0])
        else:
            kind = "direct"
            targets["?use@Self@@QAEXPAUPart@@@Z"] = imm(calls[0])
    elif kinds in ((3,), (3, 2, 3)) and len(stores) == 1:
        kind = "send"
        if len(calls) == 3:
            kind = "prepare"
            lea = s[s.index(calls[1])-1]
            if lea.mnemonic != "lea" or lea.operands[1].type != 3:
                raise ValueError("invalid member")
            offset = lea.operands[1].mem.disp
            targets["?set@Member@@QAEXH@Z"] = imm(calls[1])
    else:
        raise ValueError("unsupported operations")
    return kind, render(kind, offset), graph
