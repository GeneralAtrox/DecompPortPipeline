"""VC71 candidates for guarded allocation, clearing, initialization and release."""

_INIT = "?init@T@@QAEXH@Z"
_COMMON = """extern "C" char guard;
extern "C" void *memset(void *, int, unsigned);
struct T;
extern "C" T *alloc(int);
extern "C" void release(T *);
"""


def _guard(ins, value):
    left, right = ins.operands
    if (left.type == 3 and left.size == 1 and not left.mem.base and not left.mem.index
            and not left.mem.segment and right.type == 2 and right.imm == value):
        return left.mem.disp & 0xffffffff


def _member(size):
    return _COMMON + f"""struct A {{ int a; }};
struct B {{ int b; }};
struct T : A, B {{
    char storage[{size-8}];
    void init(int);
}};
typedef void (T::*Method)(int);
struct Self {{ void run(); }};
static __forceinline void create(Method m) {{
    T *p = alloc(sizeof(T));
    memset(p, 0, sizeof(T));
    (p->*m)(1);
    release(p);
}}
void Self::run() {{
    if (!guard) {{
        guard = 1;
        Method method = &T::init;
        create(method);
    }}
}}
"""


def _direct(size):
    return _COMMON + f"""struct T {{ unsigned words[{size//4}]; void init(int); }};
struct Self {{ Self *run(); }};
Self *Self::run() {{
    if (!guard) {{
        guard = 1;
        T *p = alloc(sizeof(T));
        memset(p, 0, sizeof(T));
        p->init(1);
        release(p);
    }}
    return this;
}}
"""


def guarded_allocation(s):
    """Recover bindings, requiring zero-fill extent to equal the allocation size."""
    if not s or s[0].mnemonic != "cmp":
        return
    guard = _guard(s[0], 0)
    if not guard:
        return
    m = " ".join(i.mnemonic for i in s)
    if m == ("cmp jne push push push push mov xor push mov mov mov call mov xor add mov "
             "mov rep stosd push lea call push call add pop pop pop pop ret"):
        if (s[6].operands[1].type != 2 or s[16].operands[1].type != 2
                or s[6].op_str.split(",")[0] != "eax" or s[7].op_str != "ecx, ecx"
                or s[10].op_str != "ebx, eax" or s[11].op_str != "ebp, ecx"
                or s[20].op_str != "ecx, [esi + ebp]" or s[21].op_str != "ebx"
                or s[19].op_str != "1"):
            return
        init = s[6].operands[1].imm
        length = s[16].operands[1].imm*4
        alloc, free, write, amount = 12, 23, 9, 8
        kind, source = "member", _member
    elif m == ("cmp push mov jne push push mov call mov xor mov mov mov mov mov mov mov "
               "add mov push mov call push call add pop mov pop ret"):
        if s[21].operands[0].type != 2 or s[19].op_str != "1" or s[9].op_str != "eax, eax":
            return
        stores = [*s[11:17], s[18], s[20]]
        for offset, ins in enumerate(stores):
            dst, src = ins.operands
            if (dst.type != 3 or dst.size != 4 or ins.reg_name(dst.mem.base) != "ecx"
                    or dst.mem.index or dst.mem.segment or dst.mem.disp != offset*4
                    or src.type != 1 or ins.reg_name(src.reg) != "eax"):
                return
        length, init = 4*len(stores), s[21].operands[0].imm
        alloc, free, write, amount = 7, 23, 6, 5
        kind, source = "direct", _direct
    else:
        return
    if (not 8 < length <= 1048576 or _guard(s[write], 1) != guard
            or s[amount].operands[0].type != 2 or s[amount].operands[0].imm != length
            or any(s[j].operands[0].type != 2 for j in (alloc, free))):
        return
    bindings = {"_guard": guard, "_alloc": s[alloc].operands[0].imm,
                "_release": s[free].operands[0].imm, _INIT: init}
    offsets = {"_guard": (0,)}
    if kind == "member":
        offsets[_INIT] = (0,)
    return kind, source(length), bindings, offsets, ()
