"""Every planted fault of Phase 5's completion modes, in one table: `run_mode_gates()`."""
from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import Callable, Sequence

from core.onboard.gates import print_gates
from core.schema import RelocSite, SliceRecord
from matching.doctor.doctor_fixtures import find_mwcc, has_msvc
from modes.mode_a.lint_steers import ban_findings, classify_steers, has_match_only_steer
from modes.mode_a.lint import LintPolicy, lint_source
from modes.mode_b.object import BlockerProvenance, ObjectPair, judge_mode_b
from modes.mode_a.plants_mode_a import run_cleanup_plants, run_linked_plants, run_lint_plants
from modes.mode_c.plants_mode_c import find_visual_cpp, run_oracle_plants, run_ppc_plants, run_zword_abi_plants, run_zword_plants
from modes.mode_c.plants_mode_c_code import run_ppc_code_plants, run_x64_code_plants
from modes.mode_a.plants_scope import run_item_plants, run_scope_plants
from symbols.plant_report import PlantReport, judge_plants

_CODE = bytes.fromhex("e80000000033c0c3")  # call Next; xor eax, eax; ret
_NAMES = ("?Open@@YAHXZ", "?Close@@YAHXZ")
_UNIT = "Engine/Loader/ver3.0/Loader.cpp"
_GAP = BlockerProvenance(
    "compiler_gap", _UNIT, "msvc6.0_rtm_sp3", ("the Rich header gives linker 6.00.8168, of the first MSVC 6",)
)
_ORDER = BlockerProvenance(
    "link_order", "Version.cpp", "the original has this unit's data before that of System",
    ("map: Version.obj .rdata 0x8c1000, System.obj .rdata 0x8c1040",),
)  # fmt: skip


def _slice(name: str, code: bytes = _CODE, target: str = "?Next@@YAXXZ") -> SliceRecord:
    reloc = RelocSite(1, "IMAGE_REL_I386_REL32", "function", target)
    text = base64.b64encode(code).decode("ascii")
    return SliceRecord("V1", "unit.obj", "x86_32", name, 0, len(code), ".text", text, (reloc,))


def run_object_plants() -> PlantReport:
    pairs = [ObjectPair(_slice(name), _slice(name)) for name in _NAMES]
    expected = {"V1": frozenset(_NAMES)}

    def accepted(
        provenance: BlockerProvenance | None = _GAP, compared: list[ObjectPair] = pairs,
        unit: str = _UNIT, has_compiler: bool = False,
    ) -> bool:  # fmt: skip
        return judge_mode_b(unit, compared, expected, provenance, lambda _: has_compiler).accepted

    def second(compiled: SliceRecord) -> list[ObjectPair]:
        return [pairs[0], ObjectPair(_slice(_NAMES[1]), compiled)]

    other_code = _CODE.replace(b"\x33\xc0", b"\x2b\xc0")  # sub eax, eax: the same effect
    faults = {
        "no blocker_provenance": accepted(None),
        "reason that says nothing": accepted(replace(_GAP, reason="too hard")),
        "empty reason": accepted(replace(_ORDER, reason=" "), unit="Version.cpp"),
        "no evidence": accepted(replace(_GAP, evidence=())),
        "compiler that does not exist": accepted(replace(_GAP, reason="msvc6.0_special")),
        "compiler that this machine has": accepted(has_compiler=True),
        "provenance of another unit": accepted(_ORDER),
        "provenance of another function": accepted(replace(_GAP, functions=(_NAMES[0],))),
    }
    ordered = partial(accepted, unit="Version.cpp")
    junk = ("aaaaaaaaaaaaaaaa",)
    excuse = "could not be bothered"
    faults |= {
        "excuse with a held key as proof": ordered(replace(_ORDER, reason=excuse, evidence=junk)),
        "order proven by a held key": ordered(replace(_ORDER, evidence=junk)),
        "order proven by prose": ordered(replace(_ORDER, evidence=("we tried it many times and it is different",))),
        "order proven by the name of a file alone": ordered(replace(_ORDER, evidence=("see splits.txt for this",))),
        "excuse beside real map lines": ordered(replace(_ORDER, reason=excuse)),
        "map lines beside a held key": ordered(replace(_ORDER, evidence=(*_ORDER.evidence, *junk))),
        "real compiler proven by a held key": accepted(replace(_GAP, evidence=junk)),
        "real compiler proven by prose": accepted(replace(_GAP, evidence=("it must be this one, trust me",))),
        "real compiler proven by an empty field": accepted(replace(_GAP, evidence=("rich_header=unknown",))),
        "real compiler proven by one digit repeated": accepted(replace(_GAP, evidence=("at 0x11111111 it differs",))),
    }
    faults |= {
        "bytes that are not exact": accepted(compared=second(_slice(_NAMES[1], other_code))),
        "reference to another function": accepted(
            compared=second(_slice(_NAMES[1], target="?Wrong@@YAXXZ"))
        ),
        "function that was not compared": accepted(compared=pairs[:1]),
        "function compared twice": accepted(compared=[*pairs, pairs[0]]),
    }
    controls = {
        "compiler that nobody has": accepted(),
        "order of the link": accepted(_ORDER, unit="src/Version.cpp"),
        "compiler shown by its fields": accepted(
            replace(_GAP, evidence=("rich_header=0x5d1f0c comp.id 0x000a1fe8", "section .text at 0x401000"))
        ),
        "order that has a name": ordered(
            replace(_ORDER, reason="icf_merge", evidence=("splits.txt: Version.cpp .text start:0x00401230",))
        ),
        "message of the linker": ordered(
            replace(_ORDER, reason="fixed_section_order", evidence=("LNK4078: multiple .rdata sections found",))
        ),
        "blocker of both functions": accepted(replace(_GAP, functions=_NAMES)),
    }
    return judge_plants(faults, controls)


Authentic = Sequence[tuple[Path, LintPolicy]]


OFFSET_FAULTS = (
    "int f(char* p) { for (int p=1; p<3; ++p) if (p==2) continue; else return *(int*)(p+4); return 0; }",
    "struct T {}; int f(T* p, int x) { if (int p=x) return p; return ((char*)p)[9]; }",
    "struct T {}; int f(T* p, int x) { while (int p=x) return p; return ((char*)p)[9]; }",
    "int f(char* p) { for (int i=0,p=1; i<2; ++i) return *(int*)(p+4); return 0; }",
    "int f(char* p) { { int i=0,p=1; return *(int*)(p+4); } }",
    "struct T { int a,b,c; }; int f(T* p){ for(int p=0;p<4;++p){} return ((char*)p)[9]; }",
    "struct T { typedef uintptr_t Addr; int f(Addr u); }; int T::f(Addr u){ return *(int*)(u+4); }",
    "namespace N { typedef uintptr_t Addr; } namespace N { int f(Addr u){ return *(int*)(u+4); } }",
    "struct T { typedef T* Ptr; Ptr m_obj; int f(); }; int T::f(){ return 9[(char*)m_obj]; }",
    "namespace A { struct T { T* m_obj; int f(); }; } namespace B { struct T { char* m_obj; }; } int A::T::f(){ return 9[(char*)m_obj]; }",
    "using Addr = uintptr_t; int f(Addr u) { { using Addr = char*; } return *(int*)(0x24+u); }",
    "using Addr = std::uintptr_t; int f(Addr u){ return *(int*)(0x24+u); }",
    "using A=uintptr_t; using B=A; using C=B; using D=C; using E=D; using F=E; using G=F; int f(G u){ return *(int*)(4+u); }",
    "int f(uintptr_t u){ return *(int*)((uintptr_t)u+4); }",
    "struct T { uintptr_t m_addr; int f(){ return *(int*)(0x24+this->m_addr); } };",
    "int f(uintptr_t u){ return *(int*)(4+static_cast<uintptr_t>(u)); }",
    "struct T { uintptr_t addr; }; int f(T* obj){ return *(int*)(obj->addr+4); }",
    "struct T { uintptr_t addr; }; int f(T obj){ return *(int*)(4+obj.addr); }",
    "int T::get() { char* p = (char*)this; return 0x24[p]; }",
    "int T::get() { char* p = (char*)this; return *(int*)&0x24[p]; }",
    "int T::get() { int* p = (int*)this; return 9[p]; }",
    "int T::get() { return 0x24[(char*)this]; }",
    "int T::get() { return 0x24[(char*)m_obj]; }",
    "int get(T* obj) { return *(int*)((0x24) + (char*)obj); }",
    "int get(uintptr_t u) { return *(int*)((0x24) + u); }",
    "int get(uintptr_t u) { return *(int*)(0x20 + 4 + u); }",
    "int T::get() { char* p = (char*)this; return *(int*)((0x24) + p); }",
    "int T::get() { char* p = (char*)this; return (0x24)[p]; }",
    "int T::get() { char* p = (char*)this; return (0x20 + 4)[p]; }",
    "int T::get() { char* p = (char*)this; return *(int*)((0x24) + (p)); }",
    "int T::get() { return 0x24[((char*)this)]; }",
    "int T::get() { char* p = (char*)this; return 0x24[(p)]; }",
    "int T::get() { return (0x24)[(char*)this]; }",
    "int get(T* obj) { return *(int*)(0x20 + 4 + (char*)obj); }",
    "int get(uintptr_t u) { return *(int*)(((0x24) + u)); }",
    "int get(uintptr_t u) { return *(int*)((0x20 + 4) + (u)); }",
    "int T::f() { return 0x24[(char*)m_obj]; }",
    "struct T { Obj* m_obj; int f(); }; int T::f() { return 0x24[(char*)m_obj]; }",
    "struct T { T* m_obj; int f(); }; int T::f() { return 0x24[(char*)this->m_obj]; }",
    "int T::f() { return 0x24[(char*)this->m_obj]; }",
    "int f(uintptr_t u) { return *(int*)(0x28-4+u); }",
    "int g(uintptr_t u) { return *(int*)(0x20+(4+u)); }",
    "typedef uintptr_t Addr; int h(Addr u) { return *(int*)(0x24+u); }",
    "using Addr2 = uintptr_t; int h2(Addr2 u) { return *(int*)(0x24+u); }",
    "int f(uintptr_t u) { return *(int*)((0x28 - 4) + u); }",
    "int f(uintptr_t u) { return *(int*)(u + (0x28 - 4)); }",
    "int f() { typedef size_t Addr; Addr u = get(); return *(int*)(4+(u-(8-2))); }",
    "int f() { using Addr = intptr_t; Addr u = get(); return *(int*)((u+4)-2); }",
    "typedef unsigned int Addr; int f(Addr u) { return *(int*)(u-4); }",
    "using Addr = uint32_t; int f(Addr u) { return *(int*)(4+u); }",
    "typedef DWORD Word; using Addr = Word; int f(Addr u) { return *(int*)(4+u); }",
    "struct U { char* m_obj; }; struct T { Obj* m_obj; int f(); }; int T::f() { return 9[(char*)m_obj]; }",
    "struct T { Obj* m_obj; int f() { return 9[(char*)m_obj]; } };",
    "using Addr = uintptr_t; int f(Addr u) { return *(int*)((2*8)+(4+(u-(2+3)))); }",
)
OFFSET_CONTROLS = (
    "int f(char* p, int x) { if (int p=x) return p; return *(int*)(p+4); }",
    "int f(char* p, int x) { while (int p=x) return p; return *(int*)(p+4); }",
    "int f(char* p){ { int p=0; } return *(int*)(p+4); }",
    "struct T { typedef char Byte; Byte* m_buf; int f(); }; int T::f(){ return 9[(char*)m_buf]; }",
    "struct T { alignas(16) char m_buf[16]; int f(){ return 9[(char*)m_buf]; } };",
    "struct T { char* (m_buf); int f(){ return 9[(char*)m_buf]; } };",
    "struct T { __declspec(align(16)) [[maybe_unused]] char m_buf[16]; int f(){ return 9[(char*)m_buf]; } };",
    "namespace A { struct T { char* m_obj; int f(); }; } namespace B { struct T { T* m_obj; }; } int A::T::f(){ return 9[(char*)m_obj]; }",
    "struct T { char* addr; }; int f(T* obj){ return *(int*)(obj->addr+4); }",
    "int get(int* arr) { return 0[arr]; }",
    "int T::get(char* m_buf) { return 9[(char*)m_buf]; }",
    "int T::get(int* n) { char* p = (char*)this; return *(int*)(n[3] + p); }",
    "int get(int* arr) { return arr[0]; }",
    "int get(int* arr, int i) { return arr[i]; }",
    "int get(char* buf) { return *(int*)(buf + 0x10); }",
    "int get(char* buf) { return *(int*)(0x10 + buf); }",
    "int T::get() { char* p = (char*)this; return *(int*)(p + sizeof(T)); }",
    "int T::get(int n) { char* p = (char*)this; return *(int*)((p) + n); }",
    "struct T { char* m_buf; int f(); }; int T::f() { char* p = m_buf; return p[9]; }",
    "struct T { int m_buf[16]; int f(); }; int T::f() { return 9[(char*)m_buf]; }",
    "struct T { char* m_buf; int f(); }; int T::f() { return 9[(char*)m_buf]; }",
    "class T { unsigned char* m_buf; public: int f(); }; int T::f() { return 9[(char*)m_buf]; }",
    "struct T { uint8_t* m_buf; int f(); }; int T::f() { return 9[(char*)m_buf]; }",
    "struct T { char* m_buf; int f(); }; int T::f() { return 9[(char*)this->m_buf]; }",
    "struct T { char* m_buf{}; int f(); }; int T::f() { return 9[(char*)m_buf]; }",
    "struct T { char *a, *m_buf; int f() { return 9[(char*)m_buf]; } };",
    "using Addr = uintptr_t; int f() { typedef char* Addr; Addr buf = get(); return *(int*)(buf+4); }",
    "struct T { char* m_buf; int f(); }; struct U { Obj* m_buf; }; int T::f() { return 9[(char*)m_buf]; }",
    "struct T { Obj* m_buf; int f(char* m_buf) { return 9[(char*)m_buf]; } };",
    "using Bytes = unsigned char*; int f(Bytes buf) { return *(int*)(4+(buf+2)); }",
    "using Addr = size_t; int f(Addr u, int n) { return *(int*)((u)+n); }",
    "int f(uintptr_t u) { return *(int*)(u + sizeof(T)); }",
)
VOLATILE_STORAGE = (
    "typedef volatile unsigned int *Reg; static Reg port;",
    "int f() { for (int N=1, b=2; N<3; ++N) if (N==2) continue; else { static volatile int g(N*b); return g; } return 0; }",
    "int f(int x) { if (int value_t=x) { static volatile int g(value_t); return g; } return 0; }",
    "int f(int x) { while (int value_t=x) { static volatile int g(value_t); return g; } return 0; }",
    "namespace N { typedef volatile int V; } static ::N::V g;",
    "namespace N { int a{1}, value{2}; } volatile int g(N::value);",
    "namespace N { typedef volatile int V; } N::V g;",
    'extern "C" { typedef volatile int V; } V g;',
    "namespace N { int value; } volatile int g(N::value);",
    "struct Config { enum { Count=4 }; }; volatile int g(Config::Count);",
    "int f(int N,int b){ static volatile int g(N*b); return g; }",
    "int f(int value_t){ static volatile int g(value_t); return g; }",
    "typedef int (* volatile VFn)(); VFn handler;",
    "int f(){ int value_t = 1; static volatile int g(value_t); return g; }",
    "int f_t(); volatile int g(f_t());",
    "volatile int g(int(42));",
    "int N, b; volatile int g(N*b);",
    "int a_t[4]; volatile int g(a_t[0]);",
    "int cb; void f(){ typedef int (*cb)(); } volatile int g(cb);",
    "typedef volatile int V; V g;",
    "using V = volatile int; void f(){ static V g; }",
    "int (* volatile fp)();", "static int (* volatile fp)();", "int (* volatile fp)() = 0;",
    "int* (* volatile fp)(int);", "static int (* volatile fp)(int) = 0;",
    "T* volatile g;", "T* volatile g = 0;", "T* volatile g(0);",
    "static T* volatile g;", "static volatile T* g;", "static volatile T* g = 0;", "static volatile T* g(0);",
    "volatile int g;", "volatile int g = 0;", "volatile int g(0);",
    "int (__stdcall * volatile fp)(int);", "int (*a)(), (* volatile b)();", "volatile int g(*p);",
    "int (* volatile tbl[(4)])();", "int (* volatile tbl[4])();", "static volatile Regs* g(0);", "volatile Regs* g(p);",
    "void f() { static int (* volatile fp)(); }", "struct T { static int (* volatile fp)(); };",
    "int n; volatile int g(n*2);", "int a[1]; volatile int h(a[0]);",
    "volatile int fn(), var;",
    "alignas(16) volatile int aligned;",
    "static int (* volatile (fp))();",
    "__declspec(align(16)) volatile int a;",
    "[[maybe_unused]] volatile int b;",
    "volatile int f(), *p;",
    "static volatile int fn(), g = 0;",
    "int (* volatile ((fp)))();",
    "int (* volatile (fp)[3])();",
    "int (* volatile ((fp)[3]))();",
    "volatile int g(a + b);", "volatile int g(fn());",
    "volatile int g(x->y);", "volatile int g(1 + 2);",
    "__attribute__((aligned(16))) volatile int a;",
    "volatile int f(int, int), g(), a[3];",
    "volatile int g(a*b);", "volatile int g(a[0]+1);",
)
VOLATILE_NONSTORAGE = (
    'extern "C" { typedef int Index; } volatile int f(Index);',
    "namespace N { typedef int (*Cb)(); } namespace N { volatile int f(Cb); }",
    "volatile int f(int (*p)[4]);", "volatile int f(int (&a)[4]);",
    "volatile int f(int (&cb)());",
    "using Fn = void (*)(volatile int*); Fn handler;",
    "typedef volatile int (*Fn)(); Fn handler;",
    "typedef volatile int Read(); Read f;",
    "typedef int (*A)(), (*B)(); volatile int f(B);",
    "typedef int A[4], B[8]; volatile int f(B);",
    "typedef int (*Cb[4])(); volatile int f(Cb);",
    "using V = volatile int; V f(int);",
    "typedef volatile int V; void f(){ V local; }",
    "struct T { int f() volatile; };", "struct T { int f() const volatile; };", "int f() volatile;",
    "struct T { volatile unsigned int* f() volatile; };", "volatile unsigned int* T::f() volatile { return 0; }",
    "volatile Regs& get_hw() { return *hw; }", "volatile int fn() { return 0; }",
    "static volatile int fn();", "volatile unsigned int* (get_hw)();", "volatile Regs* fn(uint32_t);",
    "volatile T* fn();", "static volatile T* fn(void);", "int T::f() volatile { return 0; }",
    "volatile int fn(int x);", "Regs* volatile get_hw();", "volatile Regs* get_hw();",
    "typedef int (* volatile fp)();", "struct T { int (* volatile fp)(); };",
    "void f() { int (* volatile fp)(); }", "void call(int (* volatile fp)());",
    "volatile Regs* fn(Regs);", "typedef int Index; volatile Regs* fn(Index);",
    "int (* volatile fn())();", "volatile int (*fp)();", "static int g = *(volatile int*)p;",
    "static int fn(volatile int x);", "void f(volatile Regs*);",
    "typedef int (*Callback)(); volatile int fn(Callback);",
    "using Callback = int (*)(); volatile int fn(Callback);",
    "typedef void (*Cb)(int, float); volatile Regs* fn(Cb);",
    "typedef int Arr[4]; volatile int fn(Arr);",
    "using Arr = int[4]; volatile int fn(Arr);",
    "volatile int f(), g(int, int);", "int f(volatile int x), y;",
    "int* volatile f(), var;",
    "[[maybe_unused]] volatile int fn(int);",
    "volatile int fn(Obj* p);", "volatile int fn(int a[4]);",
    "void f(int (* volatile (fp))());",
    "static int (* volatile (fn)())();",
    "volatile int fn(int (*cb)(int, float));",
)


def _steer_plants() -> PlantReport:
    faults, controls = {}, {}
    for source in OFFSET_FAULTS:
        bans = [f.text for f in lint_source(source).bans if f.rule == "offset-cast"]
        faults[source] = not bans or any(text.count("(") != text.count(")") for text in bans)
    for source in OFFSET_CONTROLS:
        controls[source] = lint_source(source).passed
    for expr in ("(this + 0)", "(0 + (uintptr_t)this)", "(1 ? this : 0)",
                 "(obj + 0)", "(0 ? 0 : (uintptr_t)obj)", "(n ? buf : (char*)obj)", "p", "q", "v", "o"):
        source = (
            "int T::get(T* const obj, char* buf, int n) { void* const p(this); char* const q = (char*)this;"
            "void* const o(obj);"
            "void* volatile v = this; return *(int*)((char*)" + expr + " + 0x24); }"
        )
        offsets = [f.severity for f in lint_source(source).findings if f.rule == "offset-cast"]
        faults["offset " + expr] = set(offsets) != {"ban"}
    pointer = "char* p = (char*)this; "
    integer = "uintptr_t u = (uintptr_t)this; "
    for body in (
        pointer + "return *(int*)((p) + 0x24);", pointer + "return *(int*)(0x24 + p);",
        integer + "return *(int*)((u) + 0x24);", integer + "return *(int*)(0x24 + u);",
        "uintptr_t u((uintptr_t)this); return *(int*)(u + 0x24);",
        "uintptr_t u{(uintptr_t)this}; return *(int*)(u + 0x24);",
        "uintptr_t u((uintptr_t)this); u += 4; return *(int*)u;",
        "uintptr_t u{(uintptr_t)this}; u -= 4; return *(int*)u;",
        integer + "u += 0x24; return *(int*)u;", integer + "u -= 0x24; return *(int*)u;",
    ):
        report = lint_source("int T::get() { " + body + " }")
        faults[body] = not any(f.rule == "offset-cast" for f in report.bans)
    for expr in ("(u) + 0x24", "0x24 + u"):
        report = lint_source("int get(uintptr_t u) { return *(int*)(" + expr + "); }")
        faults[expr] = not any(f.rule == "offset-cast" for f in report.bans)
    for body in (pointer + "return (p) + n;", pointer + "return p + sizeof(T);",
                 integer + "u += n; return (char*)u;", "return buf + 0x10;", "return 0x10 + buf;"):
        controls[body] = lint_source("char* T::get(char* buf, int n) { " + body + " }").passed
    controls["arr[i]"] = lint_source("int get(int* arr, int i) { return arr[i]; }").passed
    for expr in ("(char*)(buf + 0) + 3", "(char*)(this ? buf : buf + 1) + 3",
                 "(char*)this + n", "(char*)this + sizeof(T)", "buf + 0x24"):
        source = "char* T::get(char* const buf, int n) { return " + expr + "; }"
        controls[expr] = lint_source(source).passed

    starter = "int f(int x) { return x; }"
    for source in (
        *VOLATILE_STORAGE, "int f(){static volatile int g; return g;}",
        "static volatile unsigned int* s_hw;", "volatile unsigned int* s_hw(0);",
        "volatile int g = read();", "volatile int values[4];",
        "void f(int x, int a, int b){ x = a; x = b; }", "void f(){if(c){use(x);}else use(x);}",
        "int f(){return c ? x : (x);}", "void f(){__assume(x);}",
    ):
        faults[source] = classify_steers(starter, source) != "ban" or not ban_findings(source)
    for source in (
        *VOLATILE_NONSTORAGE,
        "int f(int x){volatile int y = x; return y;}", "int f(int* p){return *(volatile int*)p;}",
        "volatile unsigned int* get_hw() { return (volatile unsigned int*)0x40000000; }",
        "volatile unsigned int* get_hw();", "static volatile unsigned int* get_hw(int index);",
        "volatile unsigned int* T::get_hw() const { return hw; }",
        "int f(int x){int& r = x; return r;}", "int f(int x){int t = x; return t;}",
    ):
        faults[source] = classify_steers(starter, source) != "match_only" or not has_match_only_steer(starter, source)
        controls["no ban " + source] = not ban_findings(source)
    for source in (
        "int f(int x){return x+1;}", "void f(int x){x=a; x=x+b;}", "void f(int x){x=a; x=call();}",
        "void f(){ x = a; x = b; }", "void f(X x){x=1; x=2;}",
        "int f(int x){int t=x; x++; return t;}", "void f(){if(c) use(1); else use(2);}",
        'void f(){if(c) use("a"); else use("b");}', "int f(int x){int t=x;return t+t;}",
    ):
        controls[source] = classify_steers(starter, source) == "content"
    controls["unchanged volatile"] = classify_steers("volatile int g;", "volatile int g;" + starter) == "content"
    controls["only whitespace"] = classify_steers(starter, starter + " // note") == "control"
    return judge_plants(faults, controls)


def suites(authentic: Authentic = ()) -> tuple[dict[str, Callable[[], PlantReport]], tuple[str, ...]]:
    """The suites that this machine can run, and the names of those that lack their compiler.
    `authentic` are real sources that the lint must accept, with their projects' policies."""
    found = {
        "Mode A lint": partial(run_lint_plants, authentic),
        "Mode A offsets and score steers": _steer_plants,
        "Mode A lint, file scope": run_scope_plants,
        "Mode A linked": run_linked_plants,
        "Mode A data items": run_item_plants,
        "Mode B object": run_object_plants,
        "Mode C oracle": run_oracle_plants,
    }
    missing = []
    if has_msvc():
        found["Mode A clean-up, MSVC 6"] = run_cleanup_plants
    else:
        missing.append("Mode A clean-up, MSVC 6")
    if find_mwcc():
        found["Mode C on PowerPC"] = run_ppc_plants
        found["Mode C on PowerPC, tables and calls"] = run_ppc_code_plants
    else:
        missing += ["Mode C on PowerPC", "Mode C on PowerPC, tables and calls"]
    if compiler := find_visual_cpp():
        found["Mode C Zword returns"] = partial(run_zword_abi_plants, compiler)
        found["Mode C on Zword"] = partial(run_zword_plants, compiler)
        found["Mode C on Zword, tables and calls"] = partial(run_x64_code_plants, compiler)
    else:
        missing += ["Mode C Zword returns", "Mode C on Zword", "Mode C on Zword, tables and calls"]
    return found, tuple(missing)


def run_mode_plants(authentic: Authentic = ()) -> dict[str, PlantReport]:
    """Every suite, all at the same time: most of them wait for compilers and emulators."""
    found = suites(authentic)[0]
    with ThreadPoolExecutor(len(found)) as pool:
        running = {name: pool.submit(run) for name, run in found.items()}
        return {name: one.result() for name, one in running.items()}


def run_mode_gates(authentic: Authentic = (), as_json: bool = False) -> int:
    """0 if every fault was rejected and every sound control accepted, else 1."""
    missing = suites()[1]
    if missing and not as_json:
        print(f"not run, no compiler here: {', '.join(missing)}")
    return print_gates(run_mode_plants(authentic), "modes --plant", as_json)
