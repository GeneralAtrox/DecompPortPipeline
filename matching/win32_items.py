"""VC71 lazy initialization and copy-on-write candidates with two unwind states."""
from matching.win32_members import Members
from matching.win32_unwind import _link
from matching.win32_dispatch import _table
head="""extern "C" {
 __declspec(dllimport) void __stdcall DebugBreak();
 extern int head[],base[],tag[];
 extern char message[];
}
struct Log { Log(const char *); };
struct Temp {
 int *type;
 ~Temp(){type=base;}
};
struct Values { int items[3]; Values(); };
struct Item: Temp {
 struct Init { Init(int*& t){t=head;} };
 struct Inner:Init {
  Values data;
  Inner(int*& t):Init(t){}
 };
 Inner data;
 int *label;
 __forceinline Item():data(type){label=tag;}
};
"""
cls=_table({2:'void set(int)',13:'void copy(Target *)',14:'void release()',15:'bool unique()',17:'void clear(int)'})
one="""struct Self {int pad;Target *ptr;void run(int);};
void Self::run(int arg){
 Target *old=ptr;
 if(!old){
  ptr=(Target*)new Item;
  if(!ptr){Log((const char*)message); DebugBreak();}
 }
 ptr->set(arg);
}
"""
two="""struct Self {int pad;Target *ptr;void run();};
void Self::run(){
 if(ptr && !ptr->unique()){
  Target *p=(Target*)new Item;
  if(!p){Log((const char*)message); DebugBreak();}
  p->copy(ptr);ptr->release();if(ptr)ptr->clear(1);ptr=p;
 }
}
"""


def link(raw, model):
    operators = {"??2@YAPAXI@Z", "??3@YAXPAX@Z"}
    if {k for k in model.targets if k.startswith(("??2", "??3"))} != operators:
        raise ValueError("invalid allocation pair")
    return _link(raw, model.bases, model.targets, model.handler, model.info,
                 ("Temp",), "??3@YAXPAX@Z", mixed=True)


def identify(v, ins, data, imports):
    if len(ins) not in (46, 59) or data(v, 6) != bytes.fromhex("64a100000000"):
        raise ValueError("wrong body")
    clone = len(ins) == 59
    j = 4 if clone else 0
    k = 2 if clone else 0

    def word(addr):
        b = data(addr, 4)
        if len(b) != 4:
            raise ValueError("missing word")
        return int.from_bytes(b, "little")

    def relative(addr):
        return (word(addr + 1) + addr + 5) & 0xffffffff

    h = word(v + 9)
    info = word(h + 1)
    tab = word(info + 8)
    start = word(tab + 4)
    if (tab != info - 16 or word(info + 4) != 2 or start + 19 != h
            or word(tab + 12) != start + 11):
        raise ValueError("unexpected cleanup layout")
    dtor = relative(start + 14)
    debug = word(ins[35+k].address + 2)
    if imports.get(debug) != ("kernel32.dll", "DebugBreak"):
        raise ValueError("unexpected import")
    targets = {
        "__except_list": 0, "___CxxFrameHandler": relative(h + 5),
        "??2@YAPAXI@Z": relative(ins[13+j].address),
        "??3@YAXPAX@Z": relative(start + 4),
        "_head": word(ins[22+j].address + 2),
        "_base": word(dtor + 2),
        "_tag": word(ins[24+j].address + 3),
        "_message": word(ins[32+k].address + 1),
        "??0Values@@QAE@XZ": relative(ins[23+j].address),
        "??0Log@@QAE@PBD@Z": relative(ins[34+k].address),
        "__imp__DebugBreak@0": debug,
    }
    bases = {"body": v, ".text$x": start, ".xdata$x": tab, "destructor": dtor}
    return Members("clone" if clone else "lazy", head + cls + (two if clone else one),
                   bases, targets, h, info)
