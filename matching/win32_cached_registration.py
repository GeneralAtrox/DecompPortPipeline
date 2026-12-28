"""VC71 registration candidates with a cached lookup and constructor fallback."""

_SHAPE = (
    "push push push push mov call mov push mov mov call mov test je cmp jne push push "
    "mov call add call push mov call push push mov call mov call mov mov call push call "
    "push call add test mov jne push call add test je mov call jmp xor mov push mov mov "
    "call push push push push add push push push push mov call test mov mov pop je mov "
    "push call add pop pop pop pop ret"
)
_CALLS = {
    5: "_info", 10: "?first@Info@@QAEXP6AXXZ@Z", 19: "_begin", 21: "_current",
    24: "?second@Info@@QAEXP6AXXZ@Z", 28: "?base@Self@@QAEXH@Z",
    30: "?name@Type@@QAEPBDXZ", 35: "_hash", 37: "_find", 43: "??2@YAPAXI@Z",
    48: "??0Info@@QAE@XZ", 66: "?field@Info@@QAEXHPBD0PAXHHH0H@Z", 74: "_finish",
}


def _absolute(op):
    if op.type == 3 and not (op.mem.base or op.mem.index or op.mem.segment):
        return op.mem.disp & 0xffffffff


def cached_registration(s):
    """Infer the field and symbol bindings. Acceptance requires a full linked match."""
    if len(s) != 81 or " ".join(i.mnemonic for i in s) != _SHAPE:
        return
    if any(s[j].operands[0].type != 2 for j in (*_CALLS, 33, 55, 7, 22, 42, 58, 59, 63, 64)):
        return
    if any(s[j].operands[1].type != 2 for j in (29, 31, 53, 60)):
        return
    if (s[30].op_str != s[33].op_str or s[30].op_str != s[55].op_str
            or s[31].op_str != s[53].op_str):
        return
    guard, cached = _absolute(s[14].operands[0]), _absolute(s[40].operands[0])
    if guard != _absolute(s[18].operands[0]) or cached != _absolute(s[51].operands[0]):
        return
    refs = {"_guard": guard, "_cached": cached, "_top": _absolute(s[68].operands[1]),
            "_owner": s[29].operands[1].imm, "_child": s[31].operands[1].imm,
            "_label": s[63].operands[0].imm, "_firstHook": s[7].operands[0].imm,
            "_secondHook": s[22].operands[0].imm}
    if not all(refs.values()):
        return
    bindings = {name: s[j].operands[0].imm for j, name in _CALLS.items()}
    size = s[42].operands[0].imm
    offset = s[60].operands[1].imm
    width, count, mode = (s[j].operands[0].imm for j in (58, 59, 64))
    if not (0 < size <= 65536 and 0 < offset <= 1048576 and 0 < width*count <= 1048576):
        return
    if min(width, count) <= 0 or mode not in (0, 1):
        return
    source = f"""struct Self;
struct Type {{ const char *name(); }};
struct Info {{
    char storage[{size}];
    Info();
    void first(void (*)());
    void second(void (*)());
    void field(int, const char *, const char *, void *, int, int, int, const char *, int);
}};
extern "C" {{
    Info *info();
    Info *current();
    extern Info *cached;
    Info *find(int);
    int hash(const char *);
    void begin(Info *, Self *);
    void finish(Info *);
    void firstHook();
    void secondHook();
    extern Type owner, child;
    extern char label[];
    extern int *top;
    extern bool guard;
}}
struct Self {{
    char pad[{offset}];
    char value[{width*count}];
    void base(int);
    void run(bool);
}};
void Self::run(bool active) {{
    Info *p = info();
    Info *volatile save = p;
    p->first(firstHook);
    if (active) {{
        if (guard) return;
        guard = true;
        begin(p, this);
        Info *q = current();
        q->second(secondHook);
    }}
    base(0);
    const char *a = owner.name();
    cached = find(hash(child.name()));
    if (!cached) cached = new Info;
    Info *m = cached;
    m->field({mode}, label, a, &value, {count}, {width}, 0, child.name(), 0);
    top[-1] = 1;
    if (active) finish(save);
}}
"""
    return "cached", source, bindings | refs, {name: (0,) for name in refs}, ()
