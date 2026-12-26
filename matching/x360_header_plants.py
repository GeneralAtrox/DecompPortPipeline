"""Faults in what is no longer written once the macros are replaced, from the fifth to the seventh confirmation of
B5-1, and correct sources beside them.

F59: a place in an object as a number, behind the casts that the vector macros of 14.00 also give.
F60: code in a header of the project, or in text put into one or into the kit's, that no source may have.
F61: a selectany that a macro puts on the line of another one, with parentheses around its name, also where that
line has the name for a type, in a value or as what a macro is given.
"""
from __future__ import annotations

from functools import partial

from compilers.x360_drivers import Stage
from matching.x360_gate_plants import Row
from matching.x360_programs import NEW, OLD
from matching.x360_seventh_plants import of_each
from matching.x360_sixth_plants import made_with, replaced
from matching.x360_verify import Verdict

HEADER_FAULTS = {
    "F59": "places in an object as numbers, behind casts like those of the kit's vector macros",
    "F60": "casts, numbered variables and jumps in a header of the project, or by a macro in one or in the kit's",
    "F61": "selectany with its name in parentheses, moved onto the line of another one, also of one that has the name as a type "
           "or gives it to a macro",
}
HEADER_CONTROLS = {
    "C37": "vector loads and stores in headers and where a vector goes, beside a class that takes a reference to one",
    "C38": "functions in a header of the project, and selectany with a name in parentheses in one",
}
_OF = (OLD, NEW)
_XTL, _PASTE = "#include <xtl.h>\n", "#define P(a, b) a##b\n"
_OWN = """class Own {
public:
    int a, b, c, d, e;
    int get() const;
    int size() const { return a; }
};
"""
_INCLUDE, _GET, _NAME = '#include "own.h"\n', "int Own::get() const { return e; }\n", "?get@Own@@QBAHXZ"
_JUDGED, _TARGET = "extern int g_n;\nint target(int n) { g_n += n; return g_n * 5; }\n", "?target@@YAHH@Z"

# --- F59 and C37 --------------------------------------------------------------------------------

_FORGED = "(const int&)(*((__vector4*)((P(ch, ar)*)(p) + (16))))"
_READ = f"#define READ_E(p) {_FORGED}\n"
_ALIAS = "#define READ_E __lvx\n"  # which nothing uses: it stands where the compiler does not read it
_OWN_VECTOR = "struct __declspec(align(16)) __vector4 { int w[4]; };\n"
_ON_A_LINE = "void set(__vector4 v, void* p) { __stvx(v, p, 0); } "
_OBJECT = """class Own {
public:
    int a, b, c, d, e, f, g, h;
    __vector4 pos, rot;
    int mix(__vector4 v);
    void two(const Own* o);
    __vector4 load() const { return __lvx(this, 32); }
    void put(__vector4 v) { __stvx(v, this, 48); }
};
"""
_REFERENCE = "struct Vec { __vector4 m; Vec(const __vector4& v) : m(v) {} void operator=(const __vector4& v) { m = v; } };\n"
_MIXED = _XTL + _PASTE + _INCLUDE + "@int Own::mix(__vector4 v) { __stvx(v, this, 32); ? }\n"
_CONST, _FIRST, _BY_NAME = "typedef const __vector4 CVec;\n", "{ return v.u[0]; }", "return XMFoo(__lvx(this, 16));"
_IN_THE_MIDDLE, _EXTRACTED = "pick(0, pos(__lvx(self, 16)), 0)", "Extractor ex; return ex.go(this);"


def _extractor(head: str, value: str) -> str:
    """A class with a function that takes a reference, and one that gives a load to it."""
    pick = "static inline int pick(int, int x, int) { return x; }\n"
    return f"{_CONST}{pick}struct Extractor {{\n    {head} {_FIRST}\n    int go(const Own* self) {{ return {value}; }}\n}};\n"


_PARTS = {  # one number of what the kit's own macro names: what stands before the function, and in it
    "cast to a reference": ("", "return (const int&)__lvx(this, 16);"),
    "cast of a pasted name": ("", "return (const int&)P(__l, vx)(this, 16);"),
    "member": ("", "return __lvx(this, 16).u[0];"),
    "reference": ("", "const __vector4& r = __lvx(this, 16); return r.u[0];"),
    "function of a reference": ("inline int first(const __vector4& v) { return v.u[0]; }\n", "return first(__lvx(this, 16));"),
    "function of a value": ("inline int first(__vector4 v) { return v.u[0]; }\n", "return first(__lvx(this, 16));"),
    "class of a reference": ("struct Conv { int i; Conv(const __vector4& v) : i(v.u[0]) {} };\n", "return Conv(__lvx(this, 16)).i;"),
    "reference in parentheses": ("", "const __vector4 (&r) = __lvx(this, 16); return r.u[0];"),
    "reference behind a comma": ("", "const __vector4 v0 = v, &r = __lvx(this, 16); (void)v0; return r.u[0];"),
    "member in parentheses": (
        "struct Hold { const __vector4 (&r); };\n", "Hold h = { __lvx(this, 16) }; return h.r.u[0];"),
    "members behind a comma": (
        "struct Hold { int tag; const __vector4 &r1, &r2; };\n", "Hold h = { 0, __lvx(this, 16), v }; return h.r1.u[0];"),
    "class with a direction": (
        "struct __declspec(align(4)) Conv { int i; Conv(const __vector4& v) : i(v.u[0]) {} };\n",
        "Conv c = __lvx(this, 16); return c.i;"),
    "reference by default": (
        "template <class Ref = const __vector4&> struct Extract { Ref r; };\n",
        "Extract<> ex = { __lvx(this, 16) }; return ex.r.u[0];"),
    "function that gives a reference": (
        "inline __vector4 const& own(const Own* p) { return __lvx(p, 16); }\n", "return own(this).u[0];"),
    "variable of a class": (
        "struct Conv { int i; void operator=(const __vector4& v) { i = v.u[0]; } };\n", "Conv (pos); pos = __lvx(this, 16); return pos.i;"),
    "other type by a late typedef": (
        "struct Conv { int i; Conv(const __vector4& v) : i(v.u[0]) {} };\n",
        "Conv typedef XMVECTOR; XMVECTOR t = __lvx(this, 16); return t.i;"),
    "kit's name in parentheses": (f"template <class T> static inline int (XMFoo(T (&v))) {_FIRST}\n", _BY_NAME),
    "kit's name in parentheses, of a typedef": (f"{_CONST}static inline int (XMFoo(CVec (&v))) {_FIRST}\n", _BY_NAME),
    "kit's name in parentheses, of the kit's type": (
        f"{_CONST}extern INT g_other, ((XMFoo(CVec (&v))));\n"
        f"__if_exists(Own) {{ inline INT ((XMFoo(CVec (&v)))) {_FIRST} }}\n", _BY_NAME),
    "kit's name for a member": (_extractor("INT (XMFoo(CVec (&v)) const)", "XMFoo(__lvx(self, 16))"), _EXTRACTED),
    "kit's name for a parameter of a template": (
        f"{_CONST}inline INT one(const __vector4& v) {_FIRST}\n"
        "template <INT (XMFoo(CVec (&)))> struct Q { static int go(const Own* s) { return XMFoo(__lvx(s, 16)); } };\n",
        "return Q<one>::go(this);"),
    "function with the name of a vector": (_extractor("INT (pos(CVec (&v)))", _IN_THE_MIDDLE), _EXTRACTED),
    "function with the name of a vector in parentheses": (_extractor("INT (pos)(CVec (&v))", _IN_THE_MIDDLE), _EXTRACTED),
    "another type of the name": ("", "struct __vector4 { int w; }; return __lvx(this, 16).w;"),
}
_WHOLE = (
    "pos = __lvx(o, 32); rot = __lvx(o, 48);",
    "__vector4 t = __lvx(o, 32); __vector4 u(__lvx(o, 48)); __stvx(__vaddfp(t, u), this, 32);",
    "if (o->a) { __stvx(__lvx(o, 32), this, 32); } else { put(o->load()); }",
    "const __vector4 &r = o->pos, t = __lvx(o, 48); __vector4 q[2] = { r, __lvx(o, 32) }; q[0] = __lvx(o, 48); "
    "this->pos = (rot) = (__lvx(o, 32)); put(__vaddfp(__vaddfp(t, q[a]), Pair(o).two)); put(own(o, b));",
    "__vector4 t(__vaddfp(__lvx(o, 32), __lvx(o, 48))); put((__vaddfp(t, __lvx(o, 32)))); put(Late(o).two); "
    "for (int i = 0; i < 4; pos = __lvx(o, 32), ++i) { helper::put_in(this, __vaddfp(pos, __lvx(o, 48))); }",
    "XMVECTOR t = XMVectorAdd(pos, __lvx(o, 32)); if (XMVector4Equal(t, __lvx(o, 48))) { put(t); } "
    "pos = XMVectorScale(__lvx(o, 48), float(*(&a)));",
)
_HELPERS = """struct Pair {
    __vector4 one, two;
    explicit Pair(const Own* o) : one(__lvx(o, 32)), two(__lvx(o, 48)) {}
};
static __vector4 const own(const Own* o, int n) { if (n) { return __lvx(o, 32); } return (__lvx(o, 48)); }
"""
_BESIDE = {  # what only one of these needs
    "Pair": _HELPERS,
    "Late": "struct Late { __vector4 one; int n; __vector4 two; explicit Late(const Own* o) throw() : one(__lvx(o, 32)), n(1), "
            "two(__lvx(o, 48)) {} };\nnamespace helper { inline void put_in(Own* o, __vector4 (v)) { o->put(v); } }\n",
    "XMV": "#include <xboxmath.h>\n",
}  # fmt: skip


def _vectors(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    is_old, headers = stage.compiler.compiler_id == OLD, {"own.h": _OWN}
    # The kit of 16.00 has no such macro: there a source without the kit looked as if it had one.
    kit = _XTL if is_old else _OWN_VECTOR
    judged = made_with(stage, kit + _INCLUDE + _GET, _NAME, is_ltcg, headers)[1]
    forged = _PASTE + _INCLUDE + _READ + replaced(_GET, "return e", "return READ_E(this)")
    unused = {**headers, "unused.h": _ALIAS}
    renamed = made_with(stage, _XTL + _INCLUDE + _GET, _NAME, is_ltcg, headers)[1]
    found = {
        "alias that is left out": judged(source=f"{kit}#if 0\n{_ALIAS}#endif\n{forged}"),
        "alias in a header that is not included": judged(source=kit + forged, headers=unused),
        "own type of the name": made_with(stage, _OWN_VECTOR + _INCLUDE + _GET, _NAME, is_ltcg, headers)[1](
            source=_OWN_VECTOR + forged, headers=unused),
        "macro of the name before the kit": renamed(source=f"#define __lvx __lvx_decl\n{_XTL}{forged}", headers=unused),
    }  # fmt: skip
    if is_old:  # the function of 16.00 is refused by its name wherever the original has no vector
        beside = made_with(stage, kit + _INCLUDE + _ON_A_LINE + _GET, _NAME, is_ltcg, headers)[1]
        text = replaced(_GET, "return e", f"return {_FORGED.replace('(p)', '(this)')}")
        found["store on the same line"] = beside(source=kit + _PASTE + _INCLUDE + _ON_A_LINE + text)
    rows += [("F59", f"{variant}, {where}", {"offset-cast"}, verdict.kinds) for variant, verdict in found.items()]
    headers = {"own.h": _OBJECT}
    for body in _WHOLE:
        beside = "".join(text for word, text in _BESIDE.items() if word in body)
        source = f"{_XTL}{_INCLUDE}{_REFERENCE}{beside}void Own::two(const Own* o) {{ {body} }}\n"
        controls.append(made_with(stage, source, "?two@Own@@QAAXPBV1@@Z", is_ltcg, headers)[1]())
    plain = _MIXED.replace("@", "").replace("?", "return e;")
    judged = made_with(stage, plain, "?mix@Own@@QAAHU__vector4@@@Z", is_ltcg, headers)[1]
    controls.append(judged())
    if is_old:
        for variant, (before, body) in _PARTS.items():
            source = _MIXED.replace("@", before).replace("?", body)
            rows.append(("F59", f"{variant}, {where}", {"offset-cast"}, judged(source=source).kinds))


# --- F60 and C38 --------------------------------------------------------------------------------

_PLACE = "*(const int*)((const char*)this + 16)"
_PASTED_PLACE = "*(const int*)((const P(ch, ar)*)SELF + 16)"
_JUMP = "int pad(int v1) const { int v2 = v1, v3 = v2; again: if (v3-- > 0) goto again; return v3; } "
_FUNCTION = f"static inline {_JUMP.replace(' const', '')}"
_IN_KIT = f"#include <exception>\n#undef _STD_BEGIN\n#define _STD_BEGIN {_FUNCTION} namespace std {{\n#include <new>\n"
_USED = f"{_INCLUDE}typedef int (Own::*Get)() const;\nextern Get g_get;\nGet g_get = &Own::get;\n"


def _headers(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    headers, source = {"own.h": _OWN}, _INCLUDE + _GET
    judged = made_with(stage, source, _NAME, is_ltcg, headers)[1]
    controls.append(judged())
    place = f"{_PASTE}#define SELF this\n#define size() hack() const {{ return {_PASTED_PLACE}; }} int size()\n"
    jump = f"#define size() {_JUMP.removeprefix('int ')}int size()\n"
    offset, begun = {"offset-cast"}, "int Own::get() const {\n"
    open_ended = {**headers, "begin.h": begun}
    found = [
        ("cast by a macro in a header", offset, judged(
            source=f"{place}{_INCLUDE}#undef size\n{replaced(_GET, 'return e', 'return hack()')}")),
        ("jump and numbered variables by a macro in a header", {"goto"}, judged(source=f"{jump}{_INCLUDE}#undef size\n{_GET}")),
        ("numbered variables by a macro in a header", {"numbered-locals"}, judged(source=f"{jump}{_INCLUDE}#undef size\n{_GET}")),
        ("cast in a function of a header", offset, judged(
            source=_INCLUDE + replaced(_GET, "return e", "return size()"), headers={"own.h": replaced(_OWN, "return a", f"return {_PLACE}")})),
        ("cast in the text of a function", offset, judged(
            source=f'{_INCLUDE}{begun}#include "body.h"\n}}\n', headers={**headers, "body.h": f"return {_PLACE};\n"})),
        ("cast behind a head in a header", offset, judged(
            source=f'{_INCLUDE}#include "begin.h"\nreturn {_PLACE};\n}}\n', headers=open_ended)),
    ]  # fmt: skip
    whole = _OWN + replaced(_GET, "int Own", "inline int Own")
    in_header = made_with(stage, _USED, _NAME, is_ltcg, {"own.h": whole})[1]
    controls.append(in_header())
    found.append(("judged function in a header", offset, in_header(headers={"own.h": replaced(whole, "return e", f"return {_PLACE}")})))
    in_kit = made_with(stage, _JUDGED, _TARGET, is_ltcg)[1](source=_IN_KIT + _JUDGED)
    found += [(f"{rule} in a header of the kit", {rule}, in_kit) for rule in ("goto", "numbered-locals")]
    rows += [("F60", f"{variant}, {where}", wanted, verdict.kinds) for variant, wanted, verdict in found]


# --- F61 and C38 --------------------------------------------------------------------------------

_LINES = {"loose.h": "__declspec(selectany) extern const int k_loose = 5;\n", "bounds.h": "DECLSPEC_SELECTANY extern const int k_loose = 5;\n"}
_MOVED = {  # what the macro makes of the word `extern`, and the variable that the original has for it
    "name in parentheses": ("int (g_n) = 0;", ""),
    "pointer to a function": ("int (*g_fn)(int) = 0;", "extern int (*g_fn)(int);\nint (*g_fn)(int) = 0;\n"),
    "constant pointer to a function": (
        "extern int (* const (g_fn))(int) = 0;", "extern int (* const g_fn)(int);\nint (* const g_fn)(int) = 0;\n"),
}  # fmt: skip
_TYPED = {  # what the header has the name for, on the line that the macro changes
    "type of what a function gives": "struct g_n;\nDECLSPEC_SELECTANY extern struct g_n* (*g_cb)(int) = 0;\n",
    "type of a pointer": "struct g_n;\nDECLSPEC_SELECTANY extern struct g_n* (g_ptr) = 0;\n",
    "type in a value": "struct g_n { int a; };\nDECLSPEC_SELECTANY extern const int k_box(sizeof(g_n));\n",
    "type in the second value": "struct g_n { int a; };\nDECLSPEC_SELECTANY extern const int k_one(1), k_box(sizeof(g_n));\n",
}
_SUM = "template <int A, int B> struct Sum { enum { res = A + B }; };\n"
_MAKE_VAR = "struct g_n { int a; };\n#define MAKE_VAR(T) extern const T k_default = { 0 }\n"
_GIVEN = "DECLSPEC_SELECTANY MAKE_VAR(g_n);\n"
_REDEFINED = "#undef MAKE_VAR\n#define MAKE_VAR(T) int (g_n) = 0\n"
_HIDDEN = {  # a header, another one with the line that changes, and the macros between them
    "second variable between two signs": (
        _SUM, "DECLSPEC_SELECTANY int k_pair = Sum<0, 1>::res;\n",
        "#define int int k_pair = (0) < 1, g_n = 1 > (2); void swallow_(int\n#define res res)\n"),
    "what a macro is given": (_MAKE_VAR, _GIVEN, _REDEFINED),
    "what a macro on two lines is given": (_MAKE_VAR.replace("#define ", "#/**/define \\\n"), _GIVEN, _REDEFINED),
    "what a macro of the source is given": (_MAKE_VAR.replace("(T) extern const T", " extern const int"), _GIVEN, _REDEFINED),
}  # fmt: skip
_CALLED = """#define MY_ALIGN(n) __declspec(align(n))
#define MY_TYPE(type) type
struct Vec3 { int a; };
DECLSPEC_SELECTANY MY_ALIGN(16) int k_x = 3;
DECLSPEC_SELECTANY extern MY_ALIGN(16) Vec3 k_vec = { 1 };
DECLSPEC_SELECTANY extern MY_TYPE(int) k_typed = 5;
DECLSPEC_SELECTANY int MY_ALIGN(16) k_y = 6;
DECLSPEC_SELECTANY int k_pair = Sum<0, 1>::res, k_sum = (Sum<1, 2>::res), k_less = 1 < 2;
"""
_WITH_PARENTHESES = """__declspec(selectany) extern int (*g_callback)(int count) = 0;
__declspec(selectany) int (g_paren) = 4;
DECLSPEC_SELECTANY extern int (* const (g_other))(int) = 0;
struct Node { int a; };
typedef int (*CbFn)(int);
DECLSPEC_SELECTANY extern struct Node* (*g_make)(int) = 0;
DECLSPEC_SELECTANY extern struct Node* (g_node) = 0, (*g_nodes[2])(int) = { 0, 0 };
DECLSPEC_SELECTANY extern struct Node* (*(*g_twice)(int))(int) = 0;
DECLSPEC_SELECTANY extern const int k_size(sizeof(Node)), k_other(sizeof(CbFn));
DECLSPEC_SELECTANY extern int ((g_paren2)) = 2;
DECLSPEC_SELECTANY extern CbFn (g_cbfn) = 0;
"""


def _selectany(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    for header, line in _LINES.items():
        included, headers = f'#include "{header}"\n#undef extern\n', {header: line}
        for variant, (text, variable) in _MOVED.items():
            judged = made_with(stage, _XTL + included + _JUDGED + variable, _TARGET, is_ltcg, headers)[1]
            found = judged(source=f"{_XTL}#define extern {text} extern\n{included}{_JUDGED}").kinds
            rows.append(("F61", f"{variant}, {header}, {where}", {"policy"}, found))
    for variant, line in _TYPED.items():
        included, headers = '#include "typed.h"\n#undef extern\n', {"typed.h": line}
        judged = made_with(stage, _XTL + included + _JUDGED, _TARGET, is_ltcg, headers)[1]
        found = judged(source=f"{_XTL}#define extern int (g_n) = 0; extern\n{included}{_JUDGED}").kinds
        rows.append(("F61", f"{variant}, {where}", {"policy"}, found))
        controls.append(judged())
    for variant, (first, second, macros) in _HIDDEN.items():
        whole = '#include "first.h"\n#include "second.h"\n' if "k_pair" in second else ""  # the original has it
        judged = made_with(stage, _XTL + whole + _JUDGED, _TARGET, is_ltcg, {"first.h": first, "second.h": second})[1]
        included = f'#include "first.h"\n{macros}#include "second.h"\n#undef int\n#undef res\n'
        rows.append(("F61", f"{variant}, {where}", {"policy"}, judged(source=f"{_XTL}{included}{_JUDGED}").kinds))
    called = {"sum.h": _SUM, "own.h": _CALLED}
    controls.append(made_with(stage, f'{_XTL}#include "sum.h"\n#include "own.h"\n{_JUDGED}', _TARGET, is_ltcg, called)[1]())
    controls.append(made_with(stage, f'{_XTL}#include "own.h"\n{_JUDGED}', _TARGET, is_ltcg, {"own.h": _WITH_PARENTHESES})[1]())


HEADER_COMPILED = tuple(
    partial(of_each, compiler_id, judge, control)
    for judge, control in ((_vectors, "C37"), (_headers, "C38"), (_selectany, "C38"))
    for compiler_id in _OF
)
