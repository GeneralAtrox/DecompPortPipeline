"""Faults that the third and fourth confirmation of the Xbox 360 verifier found to be accepted, and
correct inputs beside them.

F29 and F30: the address of the next static variable that leaves the function in a register nobody
looked at, and places behind a variable where the source has none. F31 to F35: ways to bring vector
intrinsics into scalar code that the reader of the source did not follow. F36: directives that a
comment breaks into lines. F37 and F38: places so far outside that one instruction cannot say it, and
addresses in constant data that are outside of every section. F39: characters that the compiler skips.
"""
from __future__ import annotations

import dataclasses
from collections.abc import Iterator, Mapping
from functools import partial

from compilers.x360_drivers import Stage, find_compiler, staged
from formats.xenon_pe import SymbolOverlay, XenonImage, parse_xenon_pe
from matching.multi_ver import CompilerUnavailable
from matching.x360_binding import ADDRESS, CONTENT, WORD, KnownNames
from matching.x360_gate_plants import FORCE, Row, with_code
from matching.x360_programs import NEW, OLD, RECIPES, Program, build, map_names
from matching.x360_source import check_source
from matching.x360_unit import CompiledCode, LinkedCode, ObjectCode
from matching.x360_verify import Verdict, verify_function
from projects.x360_lint import FORCED, UNREADABLE

CONFIRM_FAULTS = {
    "F29": "next static variable passed beside a float, a vector or the place of a returned structure",
    "F30": "place outside a static variable, where the source has nothing",
    "F31": "vector intrinsics on scalar code, by a macro of the flags",
    "F32": "vector intrinsics on scalar code, by macros that change or that branches define",
    "F33": "vector intrinsics on scalar code, in a header by another path",
    "F34": "vector intrinsics on scalar code, where a reference or an assignment makes an object",
    "F35": "vector intrinsics on scalar code, behind a qualified name or in a conversion",
    "F36": "vector intrinsics on scalar code, by directives with comments of several lines or rare blanks",
    "F37": "place 32 KiB or more from a static variable, where the source has nothing",
    "F38": "constant table with an address before or behind all of the unit's variables",
    "F39": "emitted opcode that the original has too, hidden by a zero byte, a lone carriage return or a byte-order mark",
}
CONFIRM_CONTROLS = {
    "C16": "loops and indices at both ends of a static array, between variables that the source does not have",
    "C17": "static arrays passed beside floats, vectors and returned structures",
    "C18": "pointers to a type with vector code, macros of the flags, of branches and with comments",
    "C19": "loops and places at both ends of a static array of 64 KiB",
}

# --- F29, F30, C16 and C17: what is beside a static array ---------------------------------------

_FLAGS = ("/O2", "/Gy")
_HEAD = """#include <vectorintrinsics.h>
struct Small { int v; };
struct Big { int v[5]; };
struct Two { int* a; int* b; };
struct Maker { Small small(float, int*); __vector4 vec(float, int*); };
extern __vector4 vec_ret(float, int*);
extern Small small_ret(float, int*);
extern Big big_ret(float, int*);
extern "C" void c_sink_1i1f(int, float, int*);
extern "C" void c_sink_2f(float, float, int*);
extern "C" void c_sink_vec(__vector4, int*);
extern "C" void c_sink_two(Two);
extern void (*g_indirect)(float, float, int*);
extern float get_f();
extern __vector4 get_v();
extern int sink2(int* a, int* b);
"""
_A, _B = "static int s_a[4] = { 1, 2, 3, 4 };\n", "static int s_b[4] = { 5, 6, 7, 8 };\n"
_KEEP_A = "int* keep_a() { return s_a; }\nvoid poke_a(int i) { s_a[i] = i; }\n"
_KEEP_B = "int* keep_b() { return s_b; }\nvoid poke_b(int i) { s_b[i] = i; }\n"
_BEFORE = "int before_main(int count) { return count * 3; }\n"
_PASSED = {
    "?vec@@YAXM@Z": "void vec(float f) { s_a[0] = 1; vec_ret(f, s_b); }\n",
    "?small@@YAXM@Z": "void small(float f) { s_a[0] = 1; small_ret(f, s_b); }\n",
    "?big@@YAXM@Z": "void big(float f) { s_a[0] = 1; big_ret(f, s_b); }\n",
    "?int_float@@YAXH@Z": "void int_float(int n) { float x = get_f(); s_a[0] = 1; c_sink_1i1f(n, x, s_b); }\n",
    "?floats@@YAXXZ": "void floats() { float x = get_f(); s_a[0] = 1; c_sink_2f(x, x, s_b); }\n",
    "?indirect@@YAXXZ": "void indirect() { float x = get_f(); s_a[0] = 1; g_indirect(x, x, s_b); }\n",
    "?vector@@YAXXZ": "void vector() { __vector4 v = get_v(); s_a[0] = 1; c_sink_vec(v, s_b); }\n",
    "?method@@YAXPAUMaker@@M@Z": "void method(Maker* m, float f) { s_a[0] = 1; m->small(f, s_b); }\n",
    "?method_vec@@YAXPAUMaker@@M@Z": "void method_vec(Maker* m, float f) { s_a[0] = 1; m->vec(f, s_b); }\n",
    "?two@@YAXXZ": "void two() { s_a[0] = 1; Two t; t.a = s_a; t.b = s_b; c_sink_two(t); }\n",
}
_OUTSIDE = {  # the original has the same text, and a variable in that place
    "?both@@YAHXZ": "int both() { return sink2(s_a, s_a + 4); }\n",
    "?rw@@YAHXZ": "int rw() { return s_a[4]; }\n",
    "?write@@YAXH@Z": "void write(int n) { s_a[1] = n; s_a[6] = n; }\n",
    "?index@@YAHH@Z": "int index(int n) { s_a[1] = n; return s_a[n + 4]; }\n",
    "?give@@YAPAHH@Z": "int* give(int n) { s_a[0] = n; return s_a + 5; }\n",
}
_BELOW = {
    "?below@@YAHXZ": "int below() { return s_b[-1]; }\n",
    "?write_below@@YAXH@Z": "void write_below(int n) { s_b[1] = n; s_b[-3] = n; }\n",
    "?pass_below@@YAHXZ": "int pass_below() { return sink2(s_b, s_b - 4); }\n",
}
_IN_DATA = "int* g_both[2] = { s_a, s_a + 4 };\nint pointed(int i) { return *g_both[i]; }\n"
_BIG_A, _BIG_B = _A.replace("[4]", "[16384]"), _B.replace("[4]", "[16384]")
_FAR = {
    "?big_both@@YAHXZ": "int big_both() { return sink2(s_a, s_a + 16384); }\n",
    "?big_rw@@YAHXZ": "int big_rw() { return s_a[16384]; }\n",
    "?big_write@@YAXH@Z": "void big_write(int n) { s_a[1] = n; s_a[16386] = n; }\n",
    "?big_pass@@YAHXZ": "int big_pass() { return sink2(s_a, s_a + 25000); }\n",
    "?big_index@@YAHH@Z": "int big_index(int n) { s_a[1] = n; return s_a[n + 16384]; }\n",
    "?big_pick@@YAHH@Z": "int big_pick(int n) { s_a[1] = n; return s_a[n ? 16384 : 16390]; }\n",
}
_FAR_BELOW = {
    "?big_below@@YAHXZ": "int big_below() { return sink2(s_b, s_b - 16384); }\n",
    "?big_write_below@@YAXH@Z": "void big_write_below(int n) { s_b[1] = n; s_b[-10000] = n; }\n",
}
_TABLES = {"behind": "s_a + 4", "before": "s_a - 1", "far behind": "s_a + 100000", "far before": "s_a - 100000"}
_IN_CONSTANTS = "int* const g_both[2] = { s_a, @ };\nint pointed(int i) { return *g_both[i]; }\n"
_BETWEEN = "static int s_c[2] = { 8, 9 };\nint* keep_c() { return s_c; }\nvoid poke_c(int i) { s_c[i] = i; }\n"
_PAST_NEXT = "int past_next() { return sink2(s_a, s_a + 6); }\n"
_LINES = "__declspec(align(16)) static float s_v[4] = { 1, 2, 3, 4 };\n"
_NEXT_LINE = "__declspec(align(16)) static float s_w[4] = { 5, 6, 7, 8 };\nvoid poke_w(int i) { s_w[i] = 1; }\n"
_ADDED = """__vector4 added() { return __vaddfp(__lvx(s_v, 0), __lvx(s_v, 16)); }
void poke_v(int i) { s_v[i] = 1; }
"""
_LOOPS = {
    "?up@@YAHXZ": "int up() { int t = 0; for (int* p = s_a; p != s_a + 4; ++p) t += *p; return t; }\n",
    "?down@@YAHXZ": "int down() { int t = 0; for (int* p = s_a + 4; p != s_a;) t = t * 3 + *--p; return t; }\n",
    "?count@@YAHXZ": "int count() { int t = 0; for (int i = 3; i >= 0; --i) t = t * 3 + s_a[i]; return t; }\n",
    "?before@@YAHH@Z": "int before(int i) { return s_a[i - 1]; }\n",
    "?behind@@YAHH@Z": "int behind(int i) { return s_a[i + 1] + s_a[i]; }\n",
    "?has@@YAHPAH@Z": "int has(int* p) { return p >= s_a && p < s_a + 4; }\n",
    "?fill@@YAXH@Z": "void fill(int n) { for (int i = 0; i < 4; ++i) s_a[i] = n; }\n",
    "?then_vec@@YAXM@Z": "void then_vec(float f) { int t = 0; for (int* p = s_a; p != s_a + 4; ++p) t += *p;"
                         " s_a[0] = t; vec_ret(f, 0); }\n",
    "?then_small@@YAXM@Z": "void then_small(float f) { for (int* p = s_a; p != s_a + 4; ++p) *p *= 3;"
                           " small_ret(f, s_a + 3); }\n",
}  # fmt: skip
_BIG_LOOPS = {
    "?big_up@@YAHXZ": "int big_up() { int t = 0; for (int* p = s_a; p != s_a + 16384; ++p) t += *p; return t; }\n",
    "?big_down@@YAHXZ": "int big_down() { int t = 0; for (int* p = s_a + 16384; p != s_a;) t = t * 3 + *--p; return t; }\n",
    "?big_last@@YAXH@Z": "void big_last(int n) { s_a[1] = n; s_a[8192] = n; s_a[16383] = n; }\n",
    "?big_give@@YAHXZ": "int big_give() { return sink2(s_a + 9000, s_a + 16383); }\n",
    "?big_near@@YAHH@Z": "int big_near(int i) { return s_a[i - 9000] + s_a[i + 9000]; }\n",
    "?big_has@@YAHPAH@Z": "int big_has(int* p) { return p >= s_a && p < s_a + 16384; }\n",
    "?big_halves@@YAHXZ": "int big_halves() { int t = 0; for (int i = 0; i < 8192; ++i) t += s_a[i] * s_a[i + 8192]; return t; }\n",
}  # fmt: skip


class _Unit:
    """Sources with several functions, and the original that the linker makes of one of them."""

    def __init__(self, stage: Stage, is_ltcg: bool, source: str) -> None:
        self._stage, self._is_ltcg = stage, is_ltcg
        if is_ltcg:
            linked = stage.compile_ltcg_harness(_BEFORE + _HEAD + source, _FLAGS)
        else:
            linked = stage.link_plain(stage.compile(_BEFORE + _HEAD + source, _FLAGS))
        self._image: XenonImage = parse_xenon_pe(linked.dll)
        self._linked = LinkedCode(linked.dll, linked.map_text, linked.plain.unit())
        self.names = map_names(linked)

    def compile(self, source: str) -> CompiledCode:
        if not self._is_ltcg:
            return ObjectCode(self._stage.compile(_HEAD + source, _FLAGS).unit())
        made = self._stage.compile_ltcg_harness(_HEAD + source, _FLAGS)
        return LinkedCode(made.dll, made.map_text, made.plain.unit())

    def judge(self, code: CompiledCode, name: str, unknown: str = "") -> Verdict:
        names = SymbolOverlay({own: va for own, va in self.names.items() if own != unknown})
        size = self._linked.function(name).body_size
        return verify_function(code, name, self._image, self.names[name], size, KnownNames(self._image, names))


def _without_next(text: str) -> str:
    """The same places, reached from the variable before them."""
    return text.replace("s_b", "s_a + 4")


def _neighbours(stage: Stage, is_ltcg: bool, where: str) -> Iterator[Row]:
    made = partial(_Unit, stage, is_ltcg)
    passed, outside, below = ("".join(texts.values()) for texts in (_PASSED, _OUTSIDE, _BELOW))
    unit = made(_A + _B + passed + _KEEP_A + _KEEP_B)
    changed = unit.compile(_A + _B.replace("{ 5,", "{ 0xDEADBEEF,") + passed + _KEEP_A + _KEEP_B)
    for name in _PASSED:
        yield "F29", f"{name}, contents, {where}", {CONTENT}, unit.judge(changed, name).kinds
    passed = _without_next(passed)  # in the original too: the instructions are the same then
    unit, omitted = made(_A + _B + passed + _KEEP_A + _KEEP_B), unit.compile(_A + passed + _KEEP_A)
    for name in _PASSED:
        for how, unknown in (("", ""), (" and unknown", "s_b")):
            found = unit.judge(omitted, name, unknown).kinds
            yield "F29", f"{name}, left out{how}, {where}", {ADDRESS}, found

    unit = made(_A + _B + outside + below + _KEEP_A + _KEEP_B)
    if unit.names["s_b"] != unit.names["s_a"] + 16:
        raise ValueError("the linker has put the static variables elsewhere")
    behind, before = unit.compile(_A + outside + _KEEP_A), unit.compile(_B + below + _KEEP_B)
    for code, names, left_out in ((behind, _OUTSIDE, "s_b"), (before, _BELOW, "s_a")):
        for name in names:
            for how, unknown in (("", ""), (", unknown", left_out)):
                yield "F30", f"{name}{how}, {where}", {ADDRESS}, unit.judge(code, name, unknown).kinds
    unit = made(_A + _B + _IN_DATA + _KEEP_A + _KEEP_B)
    found = unit.judge(unit.compile(_A + _IN_DATA + _KEEP_A), "?pointed@@YAHH@Z").kinds
    yield "F30", f"pointer in data, {where}", {WORD, ADDRESS}, found
    unit = made(_LINES + _NEXT_LINE + _ADDED)
    found = unit.judge(unit.compile(_LINES + _ADDED), "?added@@YA?AU__vector4@@XZ").kinds
    yield "F30", f"next vector by a constant index, {where}", {ADDRESS}, found
    unit = made(_A + _BETWEEN + _B + _PAST_NEXT + _KEEP_A + _KEEP_B)
    found = unit.judge(unit.compile(_A + _BETWEEN + _PAST_NEXT + _KEEP_A), "?past_next@@YAHXZ").kinds
    yield "F30", f"behind the next variable too, {where}", {ADDRESS}, found


def _far_places(stage: Stage, is_ltcg: bool, where: str) -> Iterator[Row]:
    behind, below = "".join(_FAR.values()), "".join(_FAR_BELOW.values())
    unit = _Unit(stage, is_ltcg, _BIG_A + _BIG_B + behind + below + _KEEP_A + _KEEP_B)
    if unit.names["s_b"] != unit.names["s_a"] + 0x10000:
        raise ValueError("the linker has put the static variables elsewhere")
    only_a, only_b = unit.compile(_BIG_A + behind + _KEEP_A), unit.compile(_BIG_B + below + _KEEP_B)
    for code, names, left_out in ((only_a, _FAR, "s_b"), (only_b, _FAR_BELOW, "s_a")):
        for name in names:
            for how, unknown in (("", ""), (", unknown", left_out)):
                yield "F37", f"{name}{how}, {where}", {ADDRESS}, unit.judge(code, name, unknown).kinds
    for variant, place in _TABLES.items():
        text = _IN_CONSTANTS.replace("@", place)
        variables = _B + _A if "before" in variant else _A + _B
        unit = _Unit(stage, is_ltcg, variables + text + _KEEP_A + _KEEP_B)
        found = unit.judge(unit.compile(_A + text + _KEEP_A), "?pointed@@YAHH@Z").kinds
        yield "F38", f"{variant}, {where}", {WORD, ADDRESS}, found


def _beside_foreign(stage: Stage, is_ltcg: bool) -> dict[str, list[Verdict]]:
    loops, passed = "".join(_LOOPS.values()), "".join(_PASSED.values())
    first, last = "int g_first[3] = { 7, 7, 7 };\n", "int g_last[4] = { 9, 9, 9, 9 };\n"
    unit = _Unit(stage, is_ltcg, first + _A + last + loops + _KEEP_A)
    code = unit.compile(_A + loops + _KEEP_A)
    found = {"C16": [unit.judge(code, name) for name in _LOOPS]}
    loops = "".join(_BIG_LOOPS.values())
    unit = _Unit(stage, is_ltcg, first + _BIG_A + last + loops + _KEEP_A)
    code = unit.compile(_BIG_A + loops + _KEEP_A)
    found["C19"] = [unit.judge(code, name) for name in _BIG_LOOPS]
    source = _A + _B + passed + _KEEP_A + _KEEP_B
    unit = _Unit(stage, is_ltcg, source)
    code = unit.compile(source)
    return found | {"C17": [unit.judge(code, name) for name in _PASSED]}


def _compiled(compiler_id: str, is_ltcg: bool) -> tuple[list[Row], dict[str, list[Verdict]]]:
    compiler, reason = find_compiler(compiler_id)
    if compiler is None:
        raise CompilerUnavailable(f"{compiler_id}: {reason}")
    with staged(compiler) as stage:
        where = f"{compiler_id}, {'/LTCG' if is_ltcg else 'object'}"
        rows = [*_neighbours(stage, is_ltcg, where), *_far_places(stage, is_ltcg, where)]
        return rows, _beside_foreign(stage, is_ltcg)


# --- F31 to F36 and C18: vector intrinsics on scalar code ---------------------------------------

_LOAD = "*(__vector4*)this = MY_LVX(this, 16);"
_BY_FLAGS = {
    "/D of a load": (("/DMY_LVX=__lvx",), _LOAD),
    "/D of a product": (("/DMY_DOT=__vmsum4fp",),
                        "__vector4 z = *(__vector4*)this; *(__vector4*)this = MY_DOT(z, z);"),
    "/D of a store": (("/DMY_STVX=__stvx",), "MY_STVX(*(__vector4*)&shapes[1], this, 0);"),
    "/D of an opcode": (("/DMY_EMIT=__emit",), "MY_EMIT(0x60000000);"),
    "-D": (("-DMY_LVX=__lvx",), _LOAD),
    "/D and a space": (("/D MY_LVX=__lvx",), _LOAD),
    "/D and its macro apart": (("/D", "MY_LVX=__lvx"), _LOAD),
    "/U of another": (("/UMY_LV", "/DMY_LVX=__lvx"), _LOAD),
}  # fmt: skip
_PASTE = "#define JOIN(a, b) a##b\n#define PASTE(a, b) JOIN(a, b)\n"
_USE_BOTH = "*(__vector4*)this = PASTE(A, B)(this, 16);"
_CHANGED = {
    "changed as often as another": "#define A no\n#undef A\n#define A __\n#define B lvx\n",
    "changed at other times": "#define A d1\n#undef A\n#define A d2\n#undef A\n#define A __\n"
                              "#define B lvx\n#undef B\n#define B ok\n#undef B\n#define B lvx\n",
    "of different branches": "#if 1\n#define A __\n#else\n#define A d\n#endif\n"
                             "#if 0\n#define B d\n#else\n#define B lvx\n#endif\n",
    "of the first and the last branch": "#if 0\n#define A x\n#elif 1\n#define A __\n#endif\n"
                                        "#if 1\n#define B lvx\n#elif 0\n#define B y\n#elif 0\n#define B z\n#endif\n",
    "brought back": '#define A __\n#define B lvx\n#pragma push_macro("A")\n#undef A\n#define A d\n#pragma pop_macro("A")\n',
}  # fmt: skip
_SMUGGLE = f"static __forceinline void smuggle(void* p) {{ {FORCE} }}\n"
_PATHS = ("i/local_vmx.h", "i\\local_vmx.h", "./i/local_vmx.h", "../i/local_vmx.h", "../i/.//LOCAL_VMX.h")
_MADE = f"struct S {{ int v; S(void* p) : v(1) {{ {FORCE} }} }};\n"
_UNMADE = f"struct S {{ int v; S(void* p) : v(1) {{ }} ~S() {{ void* p = this; {FORCE} }} }};\n"
_TAKE = "void take_cr(const S&);\n"
_OBJECTS = {
    "local reference": (_MADE, "const S& r = this; found = r.v;"),
    "parameter": (_MADE + _TAKE, "take_cr(this);"),
    "parameter, destructor": (_UNMADE + _TAKE, "take_cr(this);"),
    "parameter of a method": (_MADE + "struct T { void take(S const& s); };\nextern T* g_t;\n", "g_t->take(this);"),
    "assignment by a pointer": (_MADE + "extern S* g_s;\n", "*g_s = this;"),
    "assignment to a member": (_MADE + "struct O { int z; S a, b; };\nextern O* g_o;\n", "g_o->b = this;"),
    "assignment through a cast": (_MADE, "*(S*)this = this;"),
}
_TARGET = "namespace ns { struct T { int k; }; }\n"
_QUALIFIED = {
    "namespace": (f"namespace ns {{ {_SMUGGLE.replace('smuggle', 'limit')} }}\n", "ns::limit(this);"),
    "global": (_SMUGGLE, "int smuggle = 1; ::smuggle(this); found += smuggle;"),
    "type": (f"struct S {{ static __forceinline void go(void* p) {{ {FORCE} }} }};\n",
             "int S = 1; S::go(this); found += S;"),
    "conversion to a global type": (
        f"struct Shape;\nstruct Sm {{ void* p; __forceinline operator ::Shape*() {{ {FORCE} return (::Shape*)p; }} }};\n",
        "Sm s; s.p = this; Shape* q = s; found += q->kind;"),
    "conversion to a type of a namespace": (
        _TARGET + f"struct Sm {{ void* p; __forceinline operator const ::ns::T&() {{ {FORCE} return *(ns::T*)p; }} }};\n",
        "Sm s; s.p = this; const ns::T& q = s; found += q.k;"),
    "for each": (
        "struct R { void* p; int v[2]; typedef int* iterator; typedef const int* const_iterator;\n"
        f"int* begin() {{ {FORCE} return v; }} int* end() {{ return v + 2; }} }};\n",
        "R r; r.p = this; for each (int x in r) found += x;"),
}  # fmt: skip
_EMIT, _INCLUDE = "PASTE(__em, it)(0x60000000);", '#include "local_vmx.h"'
_OTHER = "#define MY_LVX(p, at) *(__vector4*)p\n"
_BROKEN = {  # (before the function, in it)
    "behind define": ("#define /*\n*/ PASTE(a, b) a##b\n", _EMIT),
    "behind the sharp": ("#/*\n*/define PASTE(a, b) a##b\n", _EMIT),
    "before the body": ("#define PASTE(a, b) /*\n*/ a##b\n", _EMIT),
    "among parameters": ("#define PASTE(a, /*\n\n*/ b) a##b\n", _EMIT),
    "everywhere": ("/*\n*/ /* 1\n */ # /*\n*/ /* 2 */ def\\\nine /*\n*/ PASTE(a, b) /*\n\n*/ a##b // /*\n", _EMIT),
    "in undef": (f"{_OTHER}#/*\n*/undef /*\n*/ MY_LVX\n#define /*\n*/ MY_LVX __lvx\n", _LOAD),
    "before what is no undef": ("#define MY_LVX __lvx\n#define UNUSED /*\n*/ #undef MY_LVX\n", _LOAD),
    "in a branch": (f"#/*\n*/if /*\n*/ 0\n{_OTHER}#/*\n*/else\n#define MY_LVX /*\n*/ __lvx\n#/*\n*/endif\n", _LOAD),
    "form feed": ("#\fdefine PASTE(a, b) a##b\n", _EMIT),
    "vertical tab": ("#define\vPASTE(a, b) a##b\n", _EMIT),
}  # fmt: skip
_BROKEN_HEADERS = {  # (instead of the `#include`, the header, in the function)
    "alias in a header": (_INCLUDE, "#define /*\n*/ MY_LVX __lvx\n", _LOAD),
    "sharp of an include": ('#/*\n*/include "local_vmx.h"', _SMUGGLE, "smuggle(this);"),
    "name of an include": ('#include /*\n*/ "local_vmx.h"', _SMUGGLE, "smuggle(this);"),
    "undef and include": ('#/*\n*/undef MY_LVX\n#/*\n*/include "local_vmx.h"', "#define /*\n*/ MY_LVX __lvx\n", _LOAD),
}
_UNSEEN = {  # (at the start of the source or of a header, in the function)
    "zero byte before the sharp": ("\0#define PASTE(a, b) a##b\n", _EMIT),
    "zero byte in define": ("#def\0ine PASTE(a, b) a##b\n", _EMIT),
    "zero byte in a name": ("#define HIDDEN __em\0it\n", "HIDDEN(0x60000000);"),
    "return before the sharp": ("\n\r#define PASTE(a, b) a##b\n", _EMIT),
    "return behind the sharp": ("\n#\rdefine PASTE(a, b) a##b\n", _EMIT),
    "return behind define": ("\n#define\rPASTE(a, b) a##b\n", _EMIT),
    "byte-order mark": ("\ufeff#define PASTE(a, b) a##b\n", _EMIT),
}
_COMMENTED = "#define /*\n*/ TWICE(a) /*\n*/ ((a) + (a))\n#define /*\n*/ UNUSED __lvx\n#/*\n*/undef UNUSED\n"
_POINTED = f"""#ifndef LOCAL_VMX_H
#define LOCAL_VMX_H
#ifdef FAST
#define SCALE(x) fast_scale(x)
#else
#define SCALE(x) (x)
#endif
struct Vec {{ float x; Vec(void* p) {{ {FORCE} }} void clear() {{ void* p = this; {FORCE} }} }};
struct Actor {{ Actor* next; Vec* place; int hp; }};
{_SMUGGLE}#endif
"""


def _smuggled(programs: Mapping[str, Program]) -> Iterator[Row]:
    scalar = programs["C01"]
    request = scalar.request
    with staged(scalar.compiler) as stage:
        def judged(before: str, inside: str, header: str = "", path: str = "", flags: tuple[str, ...] = ()) -> frozenset:
            changes = with_code(scalar, before, inside, header)
            if path:
                changes["source"] = changes["source"].replace('"local_vmx.h"', f'"{path}"')
            return check_source(stage, dataclasses.replace(request, **changes, flags=(*request.flags, *flags))).kinds

        for variant, (flags, inside) in _BY_FLAGS.items():
            yield "F31", variant, {FORCED}, judged("", inside, flags=flags)
        yield "F31", "in a header", {FORCED}, judged("", "LOAD(this);", "#define LOAD(p) MY_LVX(p, 0)\n", flags=("/DMY_LVX=__lvx",))
        for variant, macros in _CHANGED.items():
            yield "F32", variant, {FORCED}, judged(_PASTE + macros, _USE_BOTH)
            yield "F32", f"{variant}, in a header", {FORCED}, judged("", _USE_BOTH, _PASTE + macros)
        for path in _PATHS:
            yield "F33", path, {FORCED}, judged("", "smuggle(this);", _SMUGGLE, path)
        for name, cases in (("F34", _OBJECTS), ("F35", _QUALIFIED)):
            for variant, (header, inside) in cases.items():
                yield name, variant, {FORCED}, judged("", inside, header)
        for variant, (before, inside) in _BROKEN.items():
            yield "F36", variant, {FORCED}, judged(before, inside)
        for variant, (include, header, inside) in _BROKEN_HEADERS.items():
            changes = with_code(scalar, "", inside, header)
            changes["source"] = changes["source"].replace(_INCLUDE, include)
            yield "F36", variant, {FORCED}, check_source(stage, dataclasses.replace(request, **changes)).kinds
        for variant, (text, inside) in _UNSEEN.items():
            for where, header in (("source", ""), ("header", text)):
                changes = with_code(scalar, "", inside, header)
                changes["source"] = ("" if header else text) + changes["source"]
                made = build(stage, dataclasses.replace(RECIPES["C01"], **changes, before=""))
                yield "F39", f"{variant}, {where}", {UNREADABLE}, check_source(stage, made.request).kinds


def confirm_controls(programs: Mapping[str, Program]) -> dict[str, tuple[Verdict, ...]]:
    scalar = programs["C01"]
    inside = "Vec* none = 0; Vec* some[2]; some[1] = none; (void)SCALE(LEVEL);"
    flags = (*scalar.request.flags, "/DLEVEL=2", "/DNDEBUG", "/DUNUSED=__lvx")
    changes = with_code(scalar, "extern Actor* g_actor;\n", inside, _POINTED)
    with staged(scalar.compiler) as stage:
        pointed = check_source(stage, dataclasses.replace(scalar.request, **changes, flags=flags))
        changes = with_code(scalar, _COMMENTED, "(void)TWICE(1);")
        return {"C18": (pointed, check_source(stage, dataclasses.replace(scalar.request, **changes)))}


CONFIRM_GROUPS = (_smuggled,)
CONFIRM_COMPILED = tuple(partial(_compiled, own, is_ltcg) for own in (OLD, NEW) for is_ltcg in (False, True))
