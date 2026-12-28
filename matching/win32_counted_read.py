"""VC71 counted stream reads. Compare the linked body before accepting a candidate."""
from dataclasses import dataclass

from matching.win32_dispatch import _field, _pad, _table


@dataclass(frozen=True)
class CountedRead:
    count_slot: int
    element_slot: int
    stride_offset: int
    service_size: int = 0

    def source(self):
        if any(n < 0 or n > 1024 or n % 4 for n in (self.count_slot, self.element_slot)):
            raise ValueError("invalid virtual displacement")
        if not 0 <= self.stride_offset <= 65536 or self.stride_offset % 4:
            raise ValueError("invalid stride field")
        io = _table({self.count_slot // 4: "void read(int*,int,const char*)"}).replace("Target", "IO")
        desc = f"struct Desc {{ {_pad(self.stride_offset)}int size; }};\n"
        service = _table({self.element_slot // 4: "void read(Desc*,char*,IO*)"}).replace("Target", "Service")
        get = 'extern "C" Service *get();\n'
        if self.service_size:
            if not 4 <= self.service_size <= 65536 or self.service_size % 4:
                raise ValueError("invalid service size")
            service = service.replace("};", _pad(self.service_size-4) + "Service(); };")
            get = """struct Name { int key(); };
extern "C" Name name;
extern "C" int hash(int);
extern "C" Service *find(int);
extern "C" Service *cached;
inline Service *get() {
    cached = find(hash(name.key()));
    if (!cached) cached = new Service;
    return cached;
}
"""
        # VC71 can reuse the saved IO argument slot for the local count.
        return io + desc + service + get + """extern "C" const char label[];
struct Self { void run(Desc*,char*,IO*); };
void Self::run(Desc *d, char *buf, IO *io) {
    int count;
    io->read(&count,4,label);
    char *p = buf;
    for (int i=0; i<count; ++i) {
        get()->read(d,p,io);
        p += d->size;
    }
}
"""


def _absolute(ins):
    if ins.mnemonic != "mov" or not ins.op_str.endswith(", eax"):
        return
    op = ins.operands[0]
    if op.type == 3 and not (op.mem.base or op.mem.index or op.mem.segment):
        return op.mem.disp


def identify(s):
    if len(s) not in (34, 53) or s[-1].mnemonic != "ret" or s[-1].op_str != "0xc":
        return
    direct = [18] if len(s) == 34 else [19, 21, 23, 29, 34]
    if [i for i, op in enumerate(s) if op.mnemonic == "call"] != [10, *direct, len(s)-10]:
        return
    if any(s[i].operands[0].type != 2 for i in direct):
        return
    if (s[5].mnemonic != "push" or s[5].operands[0].type != 2 or s[6].mnemonic != "push"
            or s[6].op_str != "4" or s[-9].mnemonic != "add" or not s[-9].op_str.startswith("esi, ")
            or s[-6].mnemonic != "jl" or s[-6].operands[0].imm != s[18].address):
        return
    fields = (_field(s[10], 0, "eax"), _field(s[-10], 0, "edx"), _field(s[-9], 1, "ebx"))
    if None in fields or max(fields[:2]) > 1024:
        return
    targets = {"_label": s[5].operands[0].imm}
    if len(s) == 34:
        targets["_get"] = s[18].operands[0].imm
        return CountedRead(*fields), targets
    cached = _absolute(s[26])
    if (not cached or cached != _absolute(s[37]) or s[18].mnemonic != "mov"
            or not s[18].op_str.startswith("ecx, ") or s[18].operands[1].type != 2
            or s[28].mnemonic != "push" or s[28].operands[0].type != 2):
        return
    size = s[28].operands[0].imm
    if 4 <= size <= 65536 and size % 4 == 0:
        targets.update(_name=s[18].operands[1].imm, _cached=cached)
        names = ("?key@Name@@QAEHXZ", "_hash", "_find", "??2@YAPAXI@Z", "??0Service@@QAE@XZ")
        targets.update((name, s[i].operands[0].imm) for name, i in zip(names, direct))
        return CountedRead(*fields, size), targets
