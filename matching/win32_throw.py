"""VC71 three-level C++ exception throws with a temporary string."""
from dataclasses import dataclass
from struct import unpack


@dataclass(frozen=True)
class Throw:
    kind: str
    source: str
    bases: dict
    targets: dict
    handler: int
    info: int


def source(kind, length):
    if kind not in ("length_error", "out_of_range") or not 1 <= length <= 4096:
        raise ValueError("invalid exception")
    return """struct Part {
    int tag;
    char text[16];
    unsigned length, capacity;
    void assign(const char*, unsigned);
    Part(const char *m, unsigned n) {
        capacity=15;
        length=0;
        text[0]=0;
        assign(m,n);
    }
    ~Part();
};
extern "C" char table[], msg[];
class exception {
protected:
    void *type;
    char state[8];
public:
    exception(const exception&);
};
namespace std {
class logic_error: public exception {
    char storage[28];
public:
    logic_error(const Part&);
    logic_error(const logic_error&);
};
class %(kind)s: public logic_error {
public:
    %(kind)s(const Part& p):logic_error(p) { type=table; }
    %(kind)s(const %(kind)s&);
    ~%(kind)s();
};
}
struct Self { static void run(); };
void Self::run() {
    Part p(msg,%(length)d);
    throw std::%(kind)s(p);
}
""" % {"kind": kind, "length": length}


def catch_types(descriptor, data):
    def words(a, n):
        return unpack("<%dI" % n, data(a, n*4))

    attr, destroy, forward, array = words(descriptor, 4)
    count, derived, base, root = words(array, 4)
    if attr or forward or not destroy or count != 3:
        raise ValueError("unsupported throw descriptor")
    bases, targets = {}, {}
    for j, record in enumerate((derived, base, root)):
        flags, rtti, offset, vb, disp, size, copy = words(record, 7)
        if (flags, offset, vb, disp, size) != (0, 0, 0xffffffff, 0, 12 if j == 2 else 40):
            raise ValueError("bad catchable type")
        vtable, spare = words(rtti, 2)
        if not vtable or spare or not copy or targets.setdefault("??_7type_info@@6B@", vtable) != vtable:
            raise ValueError("invalid RTTI")
        allowed = (("length_error", "out_of_range"), ("logic_error",), ("exception",))[j]
        for cls in allowed:
            tag = cls + ("@std@@" if j != 2 else "@@")
            label = b".?AV" + tag.encode() + b"\0"
            if data(rtti+8, len(label)) == label:
                break
        else:
            raise ValueError("unknown catch type")
        if not j:
            kind = cls
            bases["__TI3?AV" + tag] = descriptor
            bases["__CTA3?AV" + tag] = array
            targets["??1" + tag + "QAE@XZ"] = destroy
        symbol = "??_R0?AV" + tag + "@8"
        constructor = "??0" + tag + ("QAE@ABV0@@Z" if j == 2 else "QAE@ABV01@@Z")
        bases[symbol] = rtti
        bases["__CT" + symbol + constructor + str(size)] = record
        targets[constructor] = copy
    return kind, bases, targets


def matches_throw_body(body, v, end, next_entry, data):
    """The worklist stops after the nonreturning call. Compare even its trailing trap."""
    return (v < end < next_entry and len(body) == end-v+1 and body[-6:-5] == b"\xe8"
            and body[-1:] == b"\xcc" and body == data(v, len(body)))


def identify(v, s, data):
    shape = ("push push mov push mov sub push push lea mov mov mov call lea push lea mov "
             "call push lea push mov call")
    if (" ".join(i.mnemonic for i in s) != shape or s[0].op_str != "-1"
            or any(s[j].operands[0].type != 2 for j in (1, 6, 7, 12, 17, 18, 22))
            or s[21].operands[1].type != 2):
        raise ValueError("wrong shape")
    h, length, msg, assign, construct, descriptor, throw = (
        s[j].operands[0].imm for j in (1, 6, 7, 12, 17, 18, 22))
    if not 1 <= length <= 4096 or data(msg, length+1).find(b"\0") != length:
        raise ValueError("bad message length")
    thunk = data(h-8, 18)
    if thunk[:4] != bytes.fromhex("8d4db0e9") or thunk[8] != 184 or thunk[13] != 233:
        raise ValueError("unexpected unwind code")
    cleanup, info, frame = unpack("<IxIxI", thunk[4:])
    kind, bases, targets = catch_types(descriptor, data)
    bases.update({"body": v, ".text$x": h-8, ".xdata$x": info-8})
    targets.update({"__except_list": 0, "___CxxFrameHandler": (h+10+frame) & 0xffffffff,
                    "??1Part@@QAE@XZ": (h+cleanup) & 0xffffffff,
                    "?assign@Part@@QAEXPBDI@Z": assign, "_msg": msg,
                    "??0logic_error@std@@QAE@ABUPart@@@Z": construct,
                    "__CxxThrowException@8": throw, "_table": s[21].operands[1].imm})
    return Throw(kind, source(kind, length), bases, targets, h, info)
