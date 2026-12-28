"""Faults from the eighth and ninth confirmations of B5-1, and correct sources beside them.
These cover declaration heads, qualifiers, scopes and names supplied by other macros.

F62: a place in an object as a number, by the vector macro of 14.00, where the vector goes to a class or a reference.
F63: the same as a plain cast, in a head that the lint of every source does not read.
F64: a selectany that moves to another variable, by a macro that a second macro or a flag of the compiler names.
F65-F67: constructor pointers, partial conditional declarations and members in classes of the same name.
"""
from __future__ import annotations

from functools import partial

from compilers.x360.drivers import Stage
from matching.x360.gate_plants import Row
from matching.x360.programs import NEW, OLD
from matching.x360.seventh_plants import of_each
from matching.x360.sixth_plants import made_with
from matching.x360.verify import Verdict

EIGHTH_FAULTS = {
    "F62": "vector of the kit's macros for a class or a reference, by a name with a path, a qualifier or a word such as `and`",
    "F63": "places in an object as numbers where a constructor sets its members, or in a function with parentheses in its head",
    "F64": "selectany moved by a macro that another macro, a macro's result or a flag names",
    "F65": "numeric offset through a qualified parameter or stored pointer in a constructor initializer",
    "F66": "a conditional type definition with a declarator outside the block",
    "F67": "a conditional reference beside a whole vector of a class in another namespace",
}
EIGHTH_CONTROLS = {
    "C39": "vectors that constructors set, also of templates with parentheses in their arguments, and in lists of expressions",
    "C40": "selectany beside macros for alignment, types, sizes and flags, with and without parentheses around its name",
}
_OF = (OLD, NEW)
_FLAGS = {OLD: ("/O1", "/Ob1"), NEW: ("/O2", "/Gy")}
_OWN = """class Own {
public:
    int a, b, c, d, e, f, g, h;
    __vector4 pos, rot;
    int mix(__vector4 v);
    void two(const Own* o);
    __vector4 load() const { return __lvx(this, 32); }
    void put(__vector4 v) { __stvx(v, this, 48); }
};
"""
_OWN_PLAIN = "class Own {\npublic:\n    int a, b, c, d, e;\n    int get() const;\n};\n"
_START, _HEADERS = '#include <xtl.h>\n#include "own.h"\n', {"own.h": _OWN}
Source = tuple[str, str]  # what stands before the judged function, and in it

# --- F62 ----------------------------------------------------------------------------------------

_LOAD = "(void)dummy; pos = __lvx(this, 16); return pos.i;"
_SET = "{ int i; void operator=(const __vector4& v) { i = v.u[0]; } };\n"
_CONV = f"struct Conv {_SET}"
_IN_SPACE = f"namespace own {{ {_CONV.strip()} }}\n"
_ONE = "inline int one(const __vector4& v) { return v.u[0]; }\n"
_FN = "typedef int (*FnPtr)(const __vector4&);"
_PAIR = "template <class T> struct Pair;\n"
_MADE = "return Hold(this).pos.u[0];"


def _hold(members: str, first: str = "") -> Source:
    """A class whose constructor gives a load to `pos`, which `members` declares."""
    return f"struct Hold {{ {members} Hold(const Own* o) : {first}pos(__lvx(o, 16)) {{}} }};\n", _MADE


_TWO = "dummy(o->pos), "
_VECTORS = {
    **{f"class {word}": (f"struct {word} {_SET}", f"{word} pos; pos = __lvx(this, 16); return pos.i;") for word in ("and", "or", "not")},
    **{f"class {word}, name in parentheses": (f"struct {word} {_SET}", f"{word} (pos); pos = __lvx(this, 16); return pos.i;")
       for word in ("not", "__attribute__")},
    "global class": (_CONV, f"::Conv dummy, pos; {_LOAD}"),
    "global class behind a label": (_CONV, f"switch (1) {{ default: ::Conv dummy, pos; {_LOAD} }}"),
    "global class in a loop": (_CONV, f"for (::Conv dummy, pos; ; ) {{ {_LOAD} }}"),
    "global type with a reference behind it": _hold("const ::__vector4 dummy, &pos;", _TWO),
    "class of a namespace": (_IN_SPACE, f"own::Conv (dummy), pos; {_LOAD}"),
    "class of a global namespace": (_IN_SPACE, f"::own::Conv (dummy), pos; {_LOAD}"),
    "class of another name for a namespace": (f"{_IN_SPACE}namespace same = own;\n", f"same::Conv (dummy), pos; {_LOAD}"),
    "global class of a template": (f"template <class T> {_CONV}", f"::Conv<int> (dummy), pos; {_LOAD}"),
    "variable with the name of the kit's function": (
        f"{_FN}\n{_ONE}", "::FnPtr dummy = one, XMFoo(one); (void)dummy; return XMFoo(__lvx(this, 16));"),
    "reference with __restrict": _hold("const __vector4 (& __restrict (pos));"),
    "reference with __unaligned": _hold("const __vector4 (& __unaligned (pos));"),
    "reference with __restrict, without parentheses": _hold("const __vector4 & __restrict (pos);"),
    "reference with __restrict in more parentheses": _hold("const __vector4 (((& __restrict ((pos)))));"),
    "reference with __restrict behind a comma": _hold("const __vector4 dummy, & __restrict (pos);", _TWO),
    "reference with the path of its class": _hold("const __vector4 &Hold::pos;"),
    "constructor outside of its class": (
        "struct Other { __vector4 pos; };\nstruct Hold { const __vector4 &pos; Hold(const Own* o); };\n"
        "inline Hold::Hold(const Own* o) : pos(__lvx(o, 16)) {}\n", _MADE),
    "references of Pair<int(int)>": (
        f"{_PAIR}template <> struct Pair<int(int)> {{ const __vector4 dummy, &pos; "
        "Pair(const Own* o) : dummy(o->pos), pos(__lvx(o, 16)) {} };\n", "return Pair<int(int)>(this).pos.u[0];"),
    "class in a function that gives Pair<int(int)>": (
        f"{_CONV}template <class T> struct Pair {{ int i; }};\ninline struct Pair<int(int)> made(const Own* o) {{ ::Conv dummy, pos; "
        "(void)dummy; pos = __lvx(o, 16); Pair<int(int)> r = { pos.i }; return r; }\n", "return made(this).i;"),
    "class in a function of Pair<int(int)>": (
        f"{_CONV}{_PAIR}template <> struct Pair<int(int)> {{ static int go(const Own* o) {{ ::Conv dummy, pos; (void)dummy; "
        "pos = __lvx(o, 16); return pos.i; } };\n", "return Pair<int(int)>::go(this);"),
    "class by a part of a statement": (_CONV, f"__if_exists(Own) {{ Conv }} dummy, pos; {_LOAD}"),
    "variable of the class before such a part": (
        f"struct Hold {{ int n; struct Conv {_SET.strip()[:-1]} __if_exists(Own) {{ pos; }} "
        "int go(const Own* o) { pos = __lvx(o, 16); return pos.i; } };\n", "return Hold().go(this);"),
    "reference by a part of a declaration": _hold("const __vector4 __if_exists(Own) { & } pos;"),
}  # fmt: skip

# --- F63 ----------------------------------------------------------------------------------------

_PLACE = "*(const int*)((const char*)o + 16)"
_CASTS = {
    "member": (f"struct Hold {{ int i; Hold(const Own* o) : i({_PLACE}) {{}} }};\n", "return Hold(this).i;"),
    "member, behind throw()": (f"struct Hold {{ int i; Hold(const Own* o) throw() : i({_PLACE}) {{}} }};\n", "return Hold(this).i;"),
    "base": (
        "struct Base { int i; Base(int n) : i(n) {} };\n"
        f"struct Hold : Base {{ Hold(const Own* o) : ::Base({_PLACE}) {{}} }};\n", "return Hold(this).i;"),
    "function with its name in parentheses": (
        f"static inline int (pick)(const Own* o) {{ return {_PLACE}; }}\n", "return pick(this);"),
    "operator()": (f"struct Pick {{ int operator()(const Own* o) const {{ return {_PLACE}; }} }};\n", "return Pick()(this);"),
}  # fmt: skip

# --- F65 to F67 ---------------------------------------------------------------------------------

_POINTERS = {
    "qualified parameter": (
        "struct H { int x; H(const Own* __restrict p) : x(*(const int*)((const char*)p + 16)) {} };\n", "return H(this).x;"),
    "stored pointer": (
        "struct H { const Own* p; int x; H(const Own* q) : p(q), x(*(const int*)((const char*)p + 16)) {} };\n", "return H(this).x;"),
}  # fmt: skip
_PARTIAL = {
    "class body": (
        f"struct H {{ __if_exists(Own) {{ struct C {_SET.strip()[:-1]} }} pos; H(const Own* p) {{ pos = __lvx(p, 16); }} }};\n",
        "return H(this).pos.i;",
    ),
}
_SCOPES = {
    "conditional reference": (
        "namespace A { struct H { __vector4 pos; }; }\n"
        "struct H { __if_exists(Own) { const __vector4 &pos; } H(const Own* p); };\n"
        "inline H::H(const Own* p) : pos(__lvx(p, 16)) {}\n",
        "return H(this).pos.u[0];",
    ),
}

# --- C39 ----------------------------------------------------------------------------------------


def _special(parameters: str, own: str, base: str = "", before: str = "template <class T> struct Pair;\n") -> str:
    return (
        f"{before}template <{parameters}> struct Pair<{own}>{base} {{\n    __vector4 one, second;\n"
        "    explicit Pair(const Own* o) : one(__lvx(o, 32)), second(__lvx(o, 48)) {}\n};\n"
    )


_OF_NUMBER, _PUT = "template <int N> struct Pair;\n", "put(Pair<int(int)>(o).second);"
_RIGHT = (
    (_special("", "int(int)"), _PUT),
    (_special("class T", "T(int)"), _PUT),
    (_special("", "(1)", before=_OF_NUMBER), "put(Pair<(1)>(o).second);"),
    (_special("", "(8>>1)", before=_OF_NUMBER), "put(Pair<4>(o).second);"),
    ("template <int N> struct Base {};\n" + _special("", "int(int)", " : Base<(1)>"), _PUT),
    ("template <class T> struct In;\n" + _special("", "void(In<int(int)>)"), "put(Pair<void(In<int(int)>)>(o).second);"),
    ("template <class T> struct Pair { __vector4 one, second; void set(const Own* o); };\n"
     "template <> void Pair<int(int)>::set(const Own* o) { one = __lvx(o, 32); second = __lvx(o, 48); }\n"
     "inline struct Pair<int(int)> made(const Own* o) { Pair<int(int)> r; r.one = __lvx(o, 32), r.second = __lvx(o, 48); return r; }\n",
     "Pair<int(int)> r; r.set(o); put(r.second); put(made(o).one);"),
    ("struct Two { ::__vector4 one, two; Two(const Own* o); };\n"
     "inline Two::Two(const Own* o) : one(__lvx(o, 32)), two(__lvx(o, 48)) {}\n", "put(Two(o).two);"),
    ("inline int size(int n) { return n; }\n",
     "int n = o->a; ::size(n), pos = __lvx(o, 32); a = o->a, rot = __lvx(o, 48); ::__vector4 t, u; t = __lvx(o, 32); "
     "u = __lvx(o, 48); put(t); put(u);"),
    ("#include <iso646.h>\n", "__vector4 t = __lvx(o, 32); if (o->a and not (o->b)) { put(t); }"),
)  # fmt: skip
_VALUES = """struct Hold {
    int n;
    const int* p;
    float f;
    Hold(const Own* o) : n((int)o->b + 16), p(&o->a + 4), f((float)(o->c) * 0.5f) {}
};
"""
_SELF = {OLD: ("?mix@Own@@QAAHU__vector4@@@Z", "int Own::mix(__vector4 v) { __stvx(v, this, 32); ? }\n"),
         NEW: ("?get@Own@@QBAHXZ", "int Own::get() const { ? }\n")}  # fmt: skip


def _start(compiler_id: str) -> tuple[str, dict[str, str]]:
    return (_START, _HEADERS) if compiler_id == OLD else ('#include "own.h"\n', {"own.h": _OWN_PLAIN})


def _places(
    kind: str, sources: dict[str, Source], stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]
) -> None:
    compiler_id = stage.compiler.compiler_id
    (start, headers), (name, function) = _start(compiler_id), _SELF[compiler_id]
    judged = made_with(stage, start + function.replace("?", "return e;"), name, is_ltcg, headers)[1]
    for variant, (before, body) in sources.items():
        verdict = judged(source=start + before + function.replace("?", body))
        rows.append((kind, f"{variant}, {where}", {"offset-cast"}, verdict.kinds))


def _members(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    compiler_id = stage.compiler.compiler_id
    (start, headers), (name, function) = _start(compiler_id), _SELF[compiler_id]
    values = start + _VALUES + function.replace("?", "return Hold(this).n;")
    controls.append(made_with(stage, values, name, is_ltcg, headers)[1]())
    for before, body in _RIGHT if compiler_id == OLD else ():
        source = f"{start}{before}void Own::two(const Own* o) {{ {body} }}\n"
        controls.append(made_with(stage, source, "?two@Own@@QAAXPBV1@@Z", is_ltcg, headers)[1]())


# --- F64 and C40 --------------------------------------------------------------------------------

_JUDGED, _TARGET = "extern int g_n;\nint target(int n) { g_n += n; return g_n * 5; }\n", "?target@@YAHH@Z"
_TYPE, _ANY = "struct g_n { int a; };\n", "DECLSPEC_SELECTANY "
_BY_NAME = f"{_TYPE}#define MAKE_IMPL(T) extern const T k_default = {{ 0 }}\n#define MAKE_VAR MAKE_IMPL\n"
_HIJACK = "#define HIJACK(T) int (g_n) = 0\n"
_OTHER_NAME = f"#undef MAKE_VAR\n{_HIJACK}#define MAKE_VAR HIJACK\n"
_ID = f"{_TYPE}#define ID(x) x\n#define MAKE_VAR(T) extern const T k_default = {{ 0 }}\n"
_REDEFINED = "#undef MAKE_VAR\n#define MAKE_VAR(T) int (g_n) = 0\n"
_SIZE, _INT = f"{_TYPE}#define MAKE extern const int k_size = sizeof\n", "#undef MAKE\n#define MAKE int\n"
_KIT_NAME = "D3DCONST"  # a macro of the kit that a header of the project can define again
_MOVED = {  # a header, another one with the line that changes, the macros between them, and more flags
    "macro for a macro": (_BY_NAME, f"{_ANY}MAKE_VAR(g_n);\n", _OTHER_NAME, ()),
    "kit's name for a macro": (
        _BY_NAME.replace("MAKE_VAR", _KIT_NAME), f"{_ANY}{_KIT_NAME}(g_n);\n", _OTHER_NAME.replace("MAKE_VAR", _KIT_NAME), ()),
    "macro by a flag": (_TYPE, f"{_ANY}MAKE_VAR(g_n);\n", _HIJACK, ("/DMAKE_VAR=HIJACK",)),
    "macro that a macro gives": (_ID, f"{_ANY}ID(MAKE_VAR)(g_n);\n", _REDEFINED, ()),
    "macro that two macros give": (_ID, f"{_ANY}ID(ID(MAKE_VAR))(g_n);\n", _REDEFINED, ()),
    "macro that a macro gives, by another name": (f"{_ID}#define TO MAKE_VAR\n", f"{_ANY}ID(TO)(g_n);\n", _REDEFINED, ()),
    "macro that a macro gives, behind a type": (
        _ID, f"{_ANY}int ID(MAKE_VAR)(g_n);\n", _REDEFINED.replace("int (g_n)", "(g_n)"), ()),
    "macro for a type": (_SIZE, f"{_ANY}MAKE (g_n);\n", _INT, ()),
    "macro for a type before the selectany": (_SIZE, f"MAKE {_ANY}(g_n);\n", _INT, ()),
    "kit's macro for an identifier": (
        f"{_TYPE}#undef DEFINE_GUID\n#define DEFINE_GUID(T) extern const T k_default = {{ 0 }}\n", "DEFINE_GUID(g_n);\n",
        "#undef DEFINE_GUID\n#define DEFINE_GUID(T) __declspec(selectany) int (g_n) = 0\n", ()),
}  # fmt: skip
_BESIDE = """#define MY_ALIGN(n) __declspec(align(n))
#define REAL float
#define API extern
#define COUNT 2
#define NODE struct Node
struct Node { int a; };
DECLSPEC_SELECTANY MY_ALIGN(16) int k_x = 1;
DECLSPEC_SELECTANY int (k_paren) = 0;
DECLSPEC_SELECTANY MY_ALIGN(16) int (k_both) = 0;
DECLSPEC_SELECTANY REAL (k_real) = 0;
DECLSPEC_SELECTANY REAL (*k_call)(int) = 0;
DECLSPEC_SELECTANY API const int (k_const) = 2;
DECLSPEC_SELECTANY API int (*k_calls[COUNT])(int) = { 0, 0 };
DECLSPEC_SELECTANY NODE k_node = { 1 };
DECLSPEC_SELECTANY REAL k_value(1.0f);
DECLSPEC_SELECTANY MY_ALIGN(16) API struct Node (k_aligned) = { 1 };
DECLSPEC_SELECTANY int k_first = COUNT, (k_second) = 3;
API DECLSPEC_SELECTANY int (k_behind) = 3;
"""
_BY_FLAG = "DECLSPEC_SELECTANY K_REAL (k_real) = 0;\nDECLSPEC_SELECTANY int (k_number) = K_NUMBER;\n"
_GUID = "DEFINE_GUID(k_guid, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11);\n"
_SAID = ((_BESIDE, ()), (_BY_FLAG, ("/DK_REAL=float", "/DK_NUMBER=3")), (_GUID, ("/DINITGUID",)))


def _selectany(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    own_flags = _FLAGS[stage.compiler.compiler_id]
    for variant, (first, second, macros, flags) in _MOVED.items():
        headers = {"first.h": first, "second.h": second}
        judged = made_with(stage, f"#include <xtl.h>\n{_JUDGED}", _TARGET, is_ltcg, headers, (*own_flags, *flags))[1]
        source = f'#include <xtl.h>\n#include "first.h"\n{macros}#include "second.h"\n{_JUDGED}'
        rows.append(("F64", f"{variant}, {where}", {"policy"}, judged(source=source).kinds))
    for header, flags in _SAID:
        source = f'#include <xtl.h>\n#include "own.h"\n{_JUDGED}'
        controls.append(made_with(stage, source, _TARGET, is_ltcg, {"own.h": header}, (*own_flags, *flags))[1]())


_PARTS = 2  # of the many sources with vectors, to be judged at the same time
EIGHTH_COMPILED = (
    *(partial(of_each, OLD, partial(_places, "F62", dict(list(_VECTORS.items())[part::_PARTS])), "C39") for part in range(_PARTS)),
    *(partial(of_each, compiler_id, partial(_places, "F63", _CASTS), "C39") for compiler_id in _OF),
    *(partial(of_each, compiler_id, partial(_places, "F65", _POINTERS), "C39") for compiler_id in _OF),
    partial(of_each, OLD, partial(_places, "F66", _PARTIAL), "C39"),
    partial(of_each, OLD, partial(_places, "F67", _SCOPES), "C39"),
    *(partial(of_each, compiler_id, _members, "C39") for compiler_id in _OF),
    *(partial(of_each, compiler_id, _selectany, "C40") for compiler_id in _OF),
)
