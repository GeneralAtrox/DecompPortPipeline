"""VC71 base and member lifetimes. All candidates require full COFF comparison."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Members:
    kind: str
    source: str
    bases: dict
    targets: dict
    handler: int
    info: int


def indexed(count):
    if not 1 <= count <= 65535:
        raise ValueError("bad initial count")
    return """struct Part {
    int pad,head,count;
    int make();
    Part() { head=make(); count=0; }
    ~Part();
};
struct Index { int fields[4]; void fill(int,const int&); };
struct Self {
    char flag;
    Part list;
    Index index;
    int a,b;
    Self(const char&,int);
};
Self::Self(const char& f,int):flag(f) {
    int copy=list.head;
    index.fill(%d,copy);
    a=1;
    b=1;
}
""" % count


def header(base):
    return f"struct Temp {{ unsigned head; ~Temp() {{ head={base:#x}u; }} }};\n"


def guarded(base, head, stores):
    if len(stores) == 1 and stores[0][1] == 1 and 32 <= stores[0][0] <= 65535:
        gap = stores[0][0] - 32
        fields = (f"char gap[{gap}]; " if gap else "") + "char flag;"
        body = "flag=0;"
    elif stores and stores == [(32+4*i, 4) for i in range(len(stores))]:
        fields = f"int values[{len(stores)}];"
        body = " ".join(f"values[{i}]=0;" for i in range(len(stores)))
    else:
        raise ValueError("unsupported final fields")
    return header(base) + f"""struct Part {{
    char bytes[24];
    void init();
    Part(Temp *owner) {{ owner->head={head:#x}u; init(); }}
    ~Part();
}};
struct Tail {{ int field; Tail(int,int); }};
struct Self : Temp {{ Part p; Tail tail; {fields} Self(); }};
Self::Self():p(this),tail(0,1) {{ {body} }}
"""


def child(offset, head, nargs=0, final=None):
    if offset < 4 or offset > 65536 or offset % 4:
        raise ValueError("invalid base size")
    pad = f"char pad[{offset-4}];" if offset > 4 else ""
    if not 0 <= nargs <= 8:
        raise ValueError("bad argument count")
    names = [f"a{i}" for i in range(nargs)]
    params = ", ".join("int " + name for name in names)
    init = ":Part(" + ",".join(names) + ")" if names else ""
    fields, store = "", ""
    if final is not None:
        if not offset < final <= 65536 or final % 4:
            raise ValueError("invalid last field")
        fields = "unsigned last;"
        store = " last=0;"
    size = final-offset if final else 1
    return f"""struct Part {{ unsigned head; {pad} Part({params}); ~Part(); }};
struct Child {{ char storage[{size}]; void init(); }};
struct Self : Part {{ Child child; {fields} Self({params}); }};
Self::Self({params}){init} {{ head={head:#x}u; child.init();{store} }}
"""


def unregister(base, head, indirect=False):
    member = "Resource *resource;" if indirect else "void act();"
    action = "if (resource) resource->act(); resource=0;" if indirect else "act();"
    return header(base) + """struct Inner;
struct Resource { void act(); };
struct Service { void remove(Inner*); };
struct World { char bytes[44]; Service *s; };
extern "C" World *world;
struct Inner : Temp {
    %s
    __forceinline ~Inner() { %s world->s->remove(this); }
};
struct Self : Inner { ~Self(); };
""" % (member, action) + f"Self::~Self() {{ head={head:#x}u; }}\n"


def member_graph(address, h, data):
    def word(a):
        raw = data(a, 4)
        if len(raw) != 4:
            raise ValueError("short read")
        return int.from_bytes(raw, "little")

    if data(h, 1) != b"\xb8" or data(h+5, 1) != b"\xe9":
        raise ValueError("invalid frame")
    info = word(h+1)
    count = word(info+4)
    if count not in (1, 2) or word(info) != 0x19930520:
        raise ValueError("unsupported state count")
    tab = word(info+8)
    if tab+8*count != info:
        raise ValueError("map extent")
    start = word(tab+4)
    cursor = start
    actions = {}
    for i in range(count):
        row = tab+8*i
        if word(row) != ((i-1) & 0xffffffff) or word(row+4) != cursor:
            raise ValueError("nonlinear unwind")
        if cursor+8 > h or data(cursor, 3) != b"\x8b\x4d\xf0":
            raise ValueError("unexpected receiver")
        cursor += 3
        offset = 0
        if data(cursor, 2) == b"\x83\xc1":
            offset = int.from_bytes(data(cursor+2, 1), "little", signed=True)
            cursor += 3
            if offset <= 0:
                raise ValueError("bad adjustment")
        if offset in actions or data(cursor, 1) != b"\xe9":
            raise ValueError("invalid destructor jump")
        actions[offset] = (cursor+5+word(cursor+1)) & 0xffffffff
        cursor += 5
    if cursor != h:
        raise ValueError("cleanup extent")
    bases = {"body": address, ".text$x": start, ".xdata$x": tab}
    targets = {"__except_list": 0, "___CxxFrameHandler": (h+10+word(h+6)) & 0xffffffff}
    return info, bases, targets, actions


def identify(address, s, data):
    if len(s) < 12 or s[1].mnemonic != "push" or s[1].operands[0].type != 2:
        raise ValueError("unexpected prologue")
    calls = [i for i in s if i.mnemonic == "call"]
    if len(calls) != 2 or any(i.operands[0].type != 2 for i in calls):
        raise ValueError("expected two direct calls")
    first, second = [i.operands[0].imm & 0xffffffff for i in calls]
    h = s[1].operands[0].imm & 0xffffffff
    info, bases, targets, actions = member_graph(address, h, data)
    heads = [i.operands[1].imm & 0xffffffff for i in s if i.mnemonic == "mov"
             and i.op_str.startswith("dword ptr [esi], ") and i.operands[1].type == 2]
    if list(actions) == [4] and not heads:
        counts = [i.operands[0].imm for i in s[5:] if i.mnemonic == "push" and i.operands[0].type == 2]
        if len(counts) != 1:
            raise ValueError("missing count")
        kind, src = "index", indexed(counts[0])
        targets.update({"?make@Part@@QAEHXZ": first, "?fill@Index@@QAEXHABH@Z": second,
                        "??1Part@@QAE@XZ": actions[4]})
    elif list(actions) == [0] and len(heads) == 1:
        offsets = [i.operands[1].mem.disp for i in s if i.mnemonic == "lea"
                   and i.op_str.startswith("ecx, [esi + ")]
        if len(offsets) != 1:
            raise ValueError("missing child")
        nargs = s[-1].operands[0].imm // 4 if s[-1].mnemonic == "ret" and s[-1].operands else 0
        ends = [i.operands[0].mem.disp for i in s if i.address > calls[1].address
                and i.mnemonic == "mov" and i.op_str.startswith("dword ptr [esi + ")
                and i.operands[1].type == 2 and not i.operands[1].imm]
        final = ends[0] if len(ends) == 1 else None
        kind, src = "child", child(offsets[0], heads[0], nargs, final)
        ctor = "??0Part@@QAE@" + ("H"*nargs+"@Z" if nargs else "XZ")
        targets.update({ctor: first, "?init@Child@@QAEXXZ": second,
                        "??1Part@@QAE@XZ": actions[0]})
    elif 0 in actions and heads:
        addr = actions[0]
        if data(addr, 2) != b"\xc7\x01" or data(addr+6, 1) != b"\xc3":
            raise ValueError("missing base reset")
        reset = int.from_bytes(data(addr+2, 4), "little")
        bases["destructor"] = addr
        if list(actions) == [0, 4] and len(heads) == 1:
            stores = [(i.operands[0].mem.disp, i.operands[0].size) for i in s
                      if i.address > calls[1].address and i.mnemonic == "mov"
                      and i.operands[0].type == 3 and "[esi + " in i.op_str]
            kind, src = "guarded", guarded(reset, heads[0], stores)
            targets.update({"?init@Part@@QAEXXZ": first, "??0Tail@@QAE@HH@Z": second,
                            "??1Part@@QAE@XZ": actions[4]})
        elif list(actions) == [0] and heads == [heads[0], reset]:
            refs = [i.operands[1].mem.disp for i in s if i.mnemonic == "mov"
                    and i.op_str.startswith("eax, dword ptr [0x")]
            if len(refs) != 1:
                raise ValueError("missing global")
            indirect = any(i.op_str == "ecx, dword ptr [esi + 4]" for i in s)
            kind, src = "unregister", unregister(reset, heads[0], indirect)
            action = "?act@Resource@@QAEXXZ" if indirect else "?act@Inner@@QAEXXZ"
            targets.update({action: first, "_world": refs[0] & 0xffffffff,
                            "?remove@Service@@QAEXPAUInner@@@Z": second})
        else:
            raise ValueError("unknown layout")
    else:
        raise ValueError("unknown lifetime")
    return Members(kind, src, bases, targets, h, info)
