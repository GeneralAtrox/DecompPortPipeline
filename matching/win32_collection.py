"""VC71 collection streaming candidates, subject to full linked-body verification."""
from dataclasses import dataclass


_COMMON = """typedef unsigned U;
struct Meta { U pad[2],id; };
struct IO {
    virtual void a(); virtual void b(); virtual void c(); virtual void d(); virtual void e();
    virtual void write(int*,U,U);
    virtual void read(int*,U,U);
};
struct Service {
    virtual void a();
    virtual void read(U,void*,IO*);
    virtual void write(U,void*,IO*);
};
extern "C" Service *get();
extern "C" U make();
extern "C" U format(char*,char*,U);
extern "C" char fmt[];
"""

_LIST = """extern "C" void *allocate(U);
struct Collection {
    struct Node { Node *next,*prev; U value; };
    U pad;
    Node *head;
    int count;
    void grow(U);
    void append(U &value) {
        Node *n=head;
        Node *prev=n->prev;
        Node *x=(Node*)allocate(sizeof(Node));
        if (x) {
            x->next=n;
            x->prev=prev;
            x->value=value;
        }
        grow(1);
        n->prev=x;
        x->prev->next=x;
    }
};
"""

_VECTOR = """struct Collection {
    U pad;
    U *first,*last,*limit;
    U size() { return !first ? 0 : last-first; }
    U capacity() { return !first ? 0 : limit-first; }
    struct Iter { U *p; Iter(U *x):p(x){} };
    void insert(Iter,U,U*);
    void append(U &value) {
        if (size()<capacity()) {
            U *d=last;
            %s
            last=d+1;
        } else insert(Iter(last),1,&value);
    }
};
"""

_DEQUE = """struct Collection {
    U pad;
    U **blocks;
    U capacity,offset,count;
    U *at(U i) {
        U block=i/4;
        U index=i-block*4;
        if (block>=capacity) block-=capacity;
        return &blocks[block][index];
    }
};
"""

_READ = """    for (int i=0; i<n; ++i) {
        U value;
        Service *s=get();
        s->read(make(),&value,io);
        p->append(value);
    }
"""


@dataclass(frozen=True)
class CollectionStream:
    kind: str
    stride: int
    fmt: int
    helpers: tuple[int, ...]
    counter: int | None = None
    checked: bool = False

    def source(self):
        reading = self.counter is not None
        expected = 4 + (1 + int(self.kind == "list") if reading else 0)
        if len(self.helpers) != expected or self.helpers[1] != self.helpers[2]:
            raise ValueError("inconsistent service calls")
        if self.kind not in ("list", "vector", "deque") or (reading and self.kind == "deque"):
            raise ValueError("unknown collection")
        if self.checked and not (reading and self.kind == "vector"):
            raise ValueError("unexpected construction check")
        if not 0 < self.stride <= 65536 or (self.stride != 4 and (reading or self.kind == "list")):
            raise ValueError("invalid element size")
        bindings = {"_fmt": self.fmt, "_format": self.helpers[0],
                    "_get": self.helpers[1], "_make": self.helpers[3]}
        offsets = {"_fmt": (0,)}
        if self.kind == "list":
            layout = _LIST
            loop = "Collection::Node *it=p->head->next; it!=p->head; it=it->next"
            pointer = "&it->value"
        elif self.kind == "deque":
            layout = _DEQUE
            loop = "U it=p->offset; it!=p->offset+p->count; ++it"
            if self.stride == 1:
                layout = layout.replace("i/4", "i").replace("i-block*4", "0")
            elif self.stride != 4:
                raise ValueError("invalid block width")
            pointer = "element"
        elif reading:
            layout = _VECTOR % ("if (d) *d=value;" if self.checked else "*d=value;")
        else:
            layout = f"""struct Element {{ char bytes[{self.stride}]; }};
struct Collection {{
    U pad;
    Element *first,*last,*limit;
    U size() {{ return !first ? 0 : last-first; }}
}};
"""
            loop = "Element *it=p->first; it!=p->last; ++it"
            pointer = "it"
        if reading:
            layout += 'extern "C" U counter;\n'
            bindings["_counter"] = self.counter
            offsets["_counter"] = (0,)
            if self.kind == "list":
                bindings["_allocate"] = self.helpers[4]
                bindings["?grow@Collection@@QAEXI@Z"] = self.helpers[5]
            else:
                bindings["?insert@Collection@@QAEXUIter@1@IPAI@Z"] = self.helpers[4]
            setup = "++counter;\n    int n;"
            body = _READ
        else:
            setup = "int n=p->size();" if self.kind == "vector" else "int n=p->count;"
            fetch = "U *element=p->at(it);\n        " if self.kind == "deque" else ""
            body = f"""    for ({loop}) {{
        {fetch}Service *s=get();
        s->write(make(),{pointer},io);
    }}
"""
        if not all(isinstance(v, int) and 0 < v <= 0xffffffff for v in bindings.values()):
            raise ValueError("invalid binding")
        direction = "read" if reading else "write"
        src = _COMMON + layout + f"""struct Self {{ void run(Meta*,Collection*,IO*); }};
void Self::run(Meta *m, Collection *p, IO *io) {{
    char buf[1028];
    {setup}
    U h=format(buf+3,fmt,m->id);
    io->{direction}(&n,4,h);
    get();
{body}}}
"""
        return src, bindings, offsets


def collection_stream(seq):
    """Decode the count transfer and matching per-element service slot."""
    if (not seq or seq[0].mnemonic != "sub" or seq[0].op_str not in ("esp, 0x40c", "esp, 0x410")
            or seq[-1].mnemonic != "ret" or seq[-1].op_str != "0xc"):
        return None
    calls, slots, fmt, counters, steps = [], [], [], [], []
    order = ""
    for i in seq:
        if i.mnemonic == "call":
            arg = i.operands[0]
            if arg.type == 2:
                calls.append(arg.imm)
                order += "D"
            elif arg.type == 3 and arg.mem.base and not arg.mem.index and not arg.mem.segment:
                slots.append(arg.mem.disp)
                order += "V"
            else:
                return None
        elif i.mnemonic == "push" and i.operands[0].type == 2 and not calls:
            fmt.append(i.operands[0].imm)
        elif i.mnemonic == "add":
            dst, src = i.operands
            if dst.type == 3 and not dst.mem.base and not dst.mem.index and src.type == 2 and src.imm == 1:
                counters.append(dst.mem.disp)
            elif i.op_str.startswith("esi, ") and src.type == 2:
                steps.append(src.imm)
    if len(fmt) != 1 or len(calls) < 4 or calls[1] != calls[2]:
        return None
    if order == "DVDDDV" and slots == [20, 8] and not counters:
        if steps == [1] and any(i.op_str == "eax, dword ptr [ebx + 0x10]" for i in seq):
            return CollectionStream("deque", 1, fmt[0], tuple(calls))
        if len(steps) == 1:
            return CollectionStream("vector", steps[0], fmt[0], tuple(calls))
        if not steps:
            kind = "deque" if any(i.mnemonic == "shr" and i.op_str == "eax, 2" for i in seq) else "list"
            return CollectionStream(kind, 4, fmt[0], tuple(calls))
    if slots == [24, 4] and len(counters) == 1 and order in ("DVDDDVD", "DVDDDVDD"):
        kind = "list" if len(calls) == 6 else "vector"
        checked = kind == "vector" and any(i.mnemonic == "test" and i.op_str == "eax, eax" for i in seq)
        return CollectionStream(kind, 4, fmt[0], tuple(calls), counters[0], checked)
    return None
