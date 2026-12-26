"""Faults in what is no longer written once the macros are replaced, from the fifth confirmation of B5-1,
and correct sources beside them.

F59: a place in an object as a number, behind the casts that the vector macros of 14.00 also give.
F60: code in a header of the project, or in text put into one or into the kit's, that no source may have.
F61: a selectany that a macro puts on the line of another one, with parentheses around its name.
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
    "F61": "selectany with its name in parentheses, moved onto the line of another one",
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
_PARTS = {  # one number of what the kit's own macro names: what stands before the function, and in it
    "cast to a reference": ("", "return (const int&)__lvx(this, 16);"),
    "cast of a pasted name": ("", "return (const int&)P(__l, vx)(this, 16);"),
    "member": ("", "return __lvx(this, 16).u[0];"),
    "reference": ("", "const __vector4& r = __lvx(this, 16); return r.u[0];"),
    "function of a reference": ("inline int first(const __vector4& v) { return v.u[0]; }\n", "return first(__lvx(this, 16));"),
    "function of a value": ("inline int first(__vector4 v) { return v.u[0]; }\n", "return first(__lvx(this, 16));"),
    "class of a reference": ("struct Conv { int i; Conv(const __vector4& v) : i(v.u[0]) {} };\n", "return Conv(__lvx(this, 16)).i;"),
    "another type of the name": ("", "struct __vector4 { int w; }; return __lvx(this, 16).w;"),
}
_WHOLE = (
    "pos = __lvx(o, 32); rot = __lvx(o, 48);",
    "__vector4 t = __lvx(o, 32); __vector4 u(__lvx(o, 48)); __stvx(__vaddfp(t, u), this, 32);",
    "if (o->a) { __stvx(__lvx(o, 32), this, 32); } else { put(o->load()); }",
)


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
        source = f"{_XTL}{_INCLUDE}{_REFERENCE}void Own::two(const Own* o) {{ {body} }}\n"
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
_WITH_PARENTHESES = """__declspec(selectany) extern int (*g_callback)(int count) = 0;
__declspec(selectany) int (g_paren) = 4;
DECLSPEC_SELECTANY extern int (* const (g_other))(int) = 0;
"""


def _selectany(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    for header, line in _LINES.items():
        included, headers = f'#include "{header}"\n#undef extern\n', {header: line}
        for variant, (text, variable) in _MOVED.items():
            judged = made_with(stage, _XTL + included + _JUDGED + variable, _TARGET, is_ltcg, headers)[1]
            found = judged(source=f"{_XTL}#define extern {text} extern\n{included}{_JUDGED}").kinds
            rows.append(("F61", f"{variant}, {header}, {where}", {"policy"}, found))
    controls.append(made_with(stage, f'{_XTL}#include "own.h"\n{_JUDGED}', _TARGET, is_ltcg, {"own.h": _WITH_PARENTHESES})[1]())


HEADER_COMPILED = tuple(
    partial(of_each, compiler_id, judge, control)
    for judge, control in ((_vectors, "C37"), (_headers, "C38"), (_selectany, "C38"))
    for compiler_id in _OF
)
