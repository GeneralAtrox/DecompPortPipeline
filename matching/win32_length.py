"""VC7.1 length checks with one string temporary and an external throw."""
from dataclasses import dataclass


@dataclass(frozen=True)
class LengthError:
    length: int
    limit: int | None
    bases: dict
    targets: dict
    handler: int
    info: int

    def source(self):
        if not 0 < self.length <= 4096:
            raise ValueError("invalid message size")
        common = """struct Part {
    int pad;
    char buf[16];
    unsigned len, cap;
    void assign(const char*, unsigned);
    Part(const char *s, unsigned n) {
        cap=15;
        len=0;
        buf[0]=0;
        assign(s,n);
    }
    ~Part();
};
struct Error {
    void *table;
    char body[36];
    Error(const Part&);
};
extern "C" {
    extern char message[], descriptor[], table[];
    __declspec(noreturn) void __stdcall raise_error(Error*, void*);
}
"""
        fail = [f"Part p(message,{self.length});", "Error e(p);", "e.table=table;",
                "raise_error(&e,descriptor);"]
        if self.limit is None:
            return common + "\n".join(["struct Self { void run(); };", "void Self::run() {",
                                       *("    " + line for line in fail), "}", ""])
        if not 0 <= self.limit <= 0xffffffff:
            raise ValueError("invalid growth limit")
        return common + "\n".join([
            "struct Self { int pad[2]; unsigned size; void run(unsigned); };",
            "void Self::run(unsigned n) {", f"    if ({self.limit:#x}u-size<n) {{",
            *("        " + line for line in fail), "    }", "    size+=n;", "}", ""])


def identify(address, instructions, data):
    """Extract candidate bindings. Require full relink comparison before acceptance."""
    def immediate(i, index=0):
        if len(i.operands) <= index or i.operands[index].type != 2:
            raise ValueError("expected immediate")
        return i.operands[index].imm & 0xffffffff

    def word(a):
        raw = data(a, 4)
        if len(raw) != 4:
            raise ValueError("short read")
        return int.from_bytes(raw, "little")

    s = instructions
    block = "push push lea mov mov mov call lea push lea mov call push lea push mov call"
    checked = "mov mov push push push mov mov sub push mov sub cmp pop jae "
    tail = " add mov mov mov add ret"
    ops = " ".join(i.mnemonic for i in s)
    if ops == checked + block + tail:
        h, limit, a = immediate(s[3]), immediate(s[9], 1), s[14:31]
    elif ops == "push push mov push mov sub " + block:
        h, limit, a = immediate(s[1]), None, s[6:]
    else:
        raise ValueError("unexpected body")
    length, message = immediate(a[0]), immediate(a[1])
    if not 0 < length <= 4096:
        raise ValueError("invalid message size")
    raw = data(message, length + 1)
    if len(raw) != length + 1 or raw.find(b"\0") != length:
        raise ValueError("wrong message span")
    if data(h, 1) != b"\xb8" or data(h + 5, 1) != b"\xe9":
        raise ValueError("unexpected handler")
    info = word(h + 1)
    if word(info) != 0x19930520 or word(info + 4) != 1:
        raise ValueError("unexpected unwind state")
    tab = word(info + 8)
    if tab + 8 != info or word(tab) != 0xffffffff:
        raise ValueError("unexpected unwind map")
    cleanup = word(tab + 4)
    if cleanup + 8 != h or data(cleanup, 4) != b"\x8d\x4d\xb0\xe9":
        raise ValueError("unexpected cleanup")
    bases = {"body": address, ".text$x": cleanup, ".xdata$x": tab}
    targets = {
        "__except_list": 0, "___CxxFrameHandler": (h + 10 + word(h + 6)) & 0xffffffff,
        "??1Part@@QAE@XZ": (h + word(h - 4)) & 0xffffffff,
        "_message": message, "?assign@Part@@QAEXPBDI@Z": immediate(a[6]),
        "??0Error@@QAE@ABUPart@@@Z": immediate(a[11]), "_descriptor": immediate(a[12]),
        "_table": immediate(a[15], 1), "_raise_error@8": immediate(a[16]),
    }
    return LengthError(length, limit, bases, targets, h, info)
