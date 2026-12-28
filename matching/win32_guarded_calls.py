"""Candidates for VC71 guarded calls. Require full linked comparison."""
from matching.win32_dispatch import _field, _table


def _absolute(insn, index):
    op = insn.operands[index]
    if op.type != 3 or op.size != 4 or op.mem.base or op.mem.index or op.mem.segment:
        return None
    return op.mem.disp & 0xffffffff


def _branches(s, edges):
    return all(s[i].operands[0].type == 2 and s[i].operands[0].imm == s[j].address
               for i, j in edges)


def _payload(s):
    if not _branches(s, [(4, 7), (6, 30)]):
        return
    if (s[0].op_str != "esp, 0x20" or s[23].op_str != "esi" or
            s[29].operands or s[38].operands or s[24].op_str != "esp, 0x10" or
            s[35].op_str != "esp, 8" or any(s[i].operands[0].type != 2 for i in (16, 34))):
        return
    low, high = _absolute(s[2], 1), _absolute(s[5], 0)
    ctx, upper = _absolute(s[10], 1), _absolute(s[8], 1)
    if not low or not ctx or high != low+4 or upper != ctx+4 or abs(low-ctx) < 8:
        return
    targets = {"_hook": low, "_context": ctx, "_fallback": s[34].operands[0].imm,
               "??0Payload@@QAE@PAH0@Z": s[16].operands[0].imm}
    source = """typedef __int64 Wide;
typedef void (*Callback)(Wide, Wide);
struct Slot { Callback low; int high; };
extern "C" Slot hook;
extern "C" Wide context;
extern "C" void fallback(int, int);
struct Payload { int words[8]; Payload(int*, int*); };
inline bool active(Callback f, int h) { return f || h; }
extern "C" void run(int a, int b) {
    Callback f = hook.low;
    if (active(f, hook.high)) {
        Wide saved = context;
        Payload payload(&a, &b);
        return f(saved, (Wide)(int)&payload);
    } else {
        return fallback(a, b);
    }
}
"""
    return "payload", source, targets, {"_hook": (0, 4), "_context": (0, 4)}, ()


def _virtual_pair(s):
    if not _branches(s, [(5, 29), (9, 29), (14, 29)]):
        return
    if (any(s[i].operands[0].type != 2 for i in (15, 17, 19, 24, 31))
            or s[3].operands[1].type != 2 or s[20].op_str != "esp, 8"
            or any(s[i].op_str != "4" for i in (28, 34))):
        return
    first, second = _field(s[7], 0, "eax"), _field(s[12], 0, "edx")
    if None in (first, second) or first == second or max(first, second) > 4096:
        return
    methods = _table({first//4: "int test()", second//4: "int test2()"})
    methods = methods.replace("struct Target", "struct Self").removesuffix("};\n")
    mode, tag = s[3].operands[1].imm, s[15].operands[0].imm
    source = methods + f"""    int get();
    void set(int);
    int other(int);
    int run(int);
}};
extern "C" int make(int, int);
int Self::run(int mode) {{
    if (mode == {mode} && test() && test2()) {{
        int value = make(get(), {tag});
        set(value);
        return value;
    }}
    return other(mode);
}}
"""
    names = ("?get@Self@@QAEHXZ", "_make", "?set@Self@@QAEXH@Z", "?other@Self@@QAEHH@Z")
    targets = {name: s[i].operands[0].imm for name, i in zip(names, (17, 19, 24, 31))}
    return "virtual_pair", source, targets, {}, ()


def guarded_calls(s):
    """Infer candidate bindings. Indirect targets remain unresolved."""
    shape = " ".join(i.mnemonic for i in s)
    if shape == ("sub push mov test jne cmp je push mov push mov lea push lea push lea "
                 "call lea cdq push push push push call add pop pop pop add ret mov mov "
                 "push push call add pop add ret"):
        return _payload(s)
    if shape == ("push push mov cmp mov jne mov call test je mov mov call test je push "
                 "mov call push call add mov push mov call mov pop pop ret push mov call pop pop ret"):
        return _virtual_pair(s)
