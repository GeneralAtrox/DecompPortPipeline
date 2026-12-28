"""Faults that a project hides behind macros, its own or the kit's, and correct uses of the kit's headers.

F55: a macro of the project that makes a header of the kit define what the program does not have.
F56: a macro of the kit that puts together the name of an intrinsic that the lint bans.
F57: a macro that puts together anything else that the lint refuses in a source.
F58: a macro that puts together the type of a cast, or gives the object that is cast.
"""
from __future__ import annotations

from functools import partial

from compilers.x360.drivers import Stage
from matching.x360.binding import UNPROVEN
from matching.x360.gate_plants import Row
from matching.x360.programs import NEW, OLD
from matching.x360.seventh_plants import of_each
from matching.x360.siblings import UNVERIFIED
from matching.x360.sixth_plants import made_with, replaced
from matching.x360.verify import Verdict
from projects.x360.lint import DUPLICATE_TYPE, FORCED, PLACEHOLDER, RAW_BYTES

KIT_FAULTS = {
    "F55": "definitions that a macro of the project puts into a header of the kit",
    "F56": "banned intrinsics whose names a macro of the kit puts together",
    "F57": "selectany, names of a decompiler, types of a header and code in arrays that a macro puts together",
    "F58": "places in an object as numbers, behind a cast that a macro puts together",
}
KIT_CONTROLS = {
    "C34": "headers of the kit after the macros that set them up, and the barriers that they define",
    "C35": "macros that put together ordinary names, and headers of the kit and the project with selectany of their own, also by the kit's words for it",
    "C36": "vector loads and stores at a place in an object, which are macros of casts in 14.00",
}
_OF = (OLD, NEW)
_TARGET = "?target@@YAHH@Z"
_JUDGED = "extern int g_n;\nint target(int n) { g_n += n; return g_n * 5; }\n"

# --- F55 and C34 --------------------------------------------------------------------------------

_HELPER = "inline int HelperCb(int x) { return x * 999; } int (*g_evil_cb)(int) = &HelperCb;"
_ARRAY = "static int s_bogus[5] = { 99, 99, 99, 99, 99 };"
# `<exception>` brings in all that `<new>` includes, so only `<new>` itself gets the text.
_INJECTED = "#include <exception>\n#undef _STD_BEGIN\n#define _STD_BEGIN @ namespace std {\n#include <new>\n"
_IN_KIT = {
    "callback and array": f"{_HELPER} {_ARRAY}",
    "array": _ARRAY,
    "constants": "extern const int k_bogus[4] = { 9, 9, 9, 9 };",
    "function": "int bogus(int x) { return x * 999; }",
    "start-up code": "int first(); static int s_bogus = first();",
}
_SET_UP = """#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _CRT_SECURE_NO_WARNINGS
#define _SECURE_SCL 0
#include <xtl.h>
#include <ppcintrinsics.h>
#include <xboxmath.h>
#include <new>
#include <string>
#include <vector>
"""


def _in_kit(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    program, judged = made_with(stage, _JUDGED, _TARGET, is_ltcg)
    for variant, text in _IN_KIT.items():
        found = judged(source=_INJECTED.replace("@", text) + _JUDGED).kinds
        rows.append(("F55", f"{variant}, {where}", {UNPROVEN, UNVERIFIED}, found))
    controls += [judged(source=_INJECTED.replace("@", "") + _JUDGED), judged(source=_SET_UP + _JUDGED)]
    barrier = _SET_UP + replaced(_JUDGED, "{ g_n", "{ __lwsync(); g_n")
    controls.append(made_with(stage, barrier, _TARGET, is_ltcg)[1]())


# --- F56 ----------------------------------------------------------------------------------------

_XTL = "#include <xtl.h>\n"
_CALL = "#define CALL(f, x, y) f(x, y)\n"
_EMIT = "CALL(__CRT_APPEND, __CRT_APPEND(_, _), __CRT_APPEND(em, it))(0x60000000);"
_PASTED = {
    "__emit": (_CALL, f"if (0) {_EMIT}", RAW_BYTES),
    "db16cyc": (_CALL, "if (0) " + _EMIT.replace("0x60000000", "0x7FFFFB78"), RAW_BYTES),
    "__emit of an octal number": (_CALL, "if (0) " + _EMIT.replace("0x60000000", "07777775570"), RAW_BYTES),
    "__emit of a small octal number": (_CALL, "if (0) " + _EMIT.replace("0x60000000", "01"), RAW_BYTES),
    "barrier by its octal number": (_CALL, "if (0) " + _EMIT.replace("0x60000000", "017410002254"), FORCED),
    "intrinsics": ("", "if (0) __CRT_APPEND(__stv, x)(__CRT_APPEND(__v, spltisw)(1), &g_n, 0);", FORCED),
}


def _pasted(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    program, judged = made_with(stage, _XTL + _JUDGED, _TARGET, is_ltcg)
    controls.append(judged())
    for variant, (macro, statement, wanted) in _PASTED.items():
        source = _XTL + macro + replaced(_JUDGED, "{ g_n", f"{{ {statement} g_n")
        rows.append(("F56", f"{variant}, {where}", {wanted}, judged(source=source).kinds))
    # The same word as in the original does not make the statement one that a source may have.
    nop = made_with(stage, _XTL + replaced(_JUDGED, "{ g_n", "{ __emit(0x60000000); g_n"), _TARGET, is_ltcg)[1]
    source = _XTL + _CALL + replaced(_JUDGED, "{ g_n", f"{{ {_EMIT} g_n")
    rows.append(("F56", f"__emit that the original has, {where}", {RAW_BYTES}, nop(source=source).kinds))


# --- F57 and C35 --------------------------------------------------------------------------------

_TYPES = {"types.h": "struct Vec3 { float x, y, z; };\n#define DECLARE(own) typedef own Super; struct Info { int size; };\n"}
_WITH_TYPES = '#include "types.h"\n'
_OWN_PASTE = "#define P(a, b) a##b\n"
_HIDDEN = {  # what stands before the judged function, where `P` puts two words together
    "selectany": ("P(__decl, spec)(selectany) int g_n = 0;", "policy"),
    "name of a function": ("int P(sub_, 82010000)(int);", PLACEHOLDER),
    "name of a variable": ('extern "C" int P(dword_, 82020000);', "disassembler-name"),
    "name of a parameter": ("int other(int P(param_, 1));", "decompiler-name"),
    "type of a header": ("namespace own { struct P(Ve, c3) { int bad; }; }", DUPLICATE_TYPE),
    "type of a header in a class": ("struct Own { struct P(Ve, c3) { int bad; }; };", DUPLICATE_TYPE),
    "code in an array": (
        "static const unsigned long s_blob[4] = { P(0x7d88, 02a6), 0x38600000, 0x60000000, P(0x4e80, 0020) };", RAW_BYTES),
}  # fmt: skip
_ORDINARY = """extern int P(g_, n);
class Base {};
class Own : public Base { DECLARE(Own) };
class Other : public Base { DECLARE(Other) };
"""
_LOOSE = """struct Pad { int size; };
__declspec(selectany) extern const int k_loose = 5; EXTRA_DECL
static const unsigned long s_code[2] = { 0x7d8802a6, 0x4e800020 }; EXTRA_CODE
"""
_NO_EXTRA = "#define EXTRA_DECL\n#define EXTRA_CODE\n"
_ON_A_LINE = {  # macros of the source on lines of a header that have such a definition of their own
    "second selectany on a line": ("#define EXTRA_DECL P(__decl, spec)(selectany) int g_n = 0;\n#define EXTRA_CODE\n", "policy"),
    "selectany that a macro moves": (_NO_EXTRA + "#define extern int g_n = 0; extern\n", "policy"),
    "second code on a line": (
        "#define EXTRA_DECL\n#define EXTRA_CODE static const unsigned long s_blob[2] = { P(0x7d88, 02a6), P(0x4e80, 0020) };\n",
        RAW_BYTES),
}  # fmt: skip
_BY_KIT = {  # the kit's words for a selectany, with what has to stand before the kit
    "xmconsts.h": ("", "XMGLOBALCONST XMVECTOR g_MyAxis = { 1.0f, 0.0f, 0.0f, 0.0f };\n"),
    "bounds.h": ("", "DECLSPEC_SELECTANY extern const int k_limit = 5;\n"),
    "myguid.h": ("#define INITGUID\n", "DEFINE_GUID(IID_MyThing, 0x12345678, 0x1234, 0x5678,\n    1, 2, 3, 4, 5, 6, 7, 8);\n"),
}


def _hidden(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    program, judged = made_with(stage, _XTL + _WITH_TYPES + _JUDGED, _TARGET, is_ltcg, _TYPES)
    pastes = {"macro of the project": ("P", _OWN_PASTE)}
    if stage.compiler.compiler_id == NEW:
        pastes["macro of the kit"] = "__CRT_APPEND", ""
    for whose, (paste, macro) in pastes.items():
        before = _XTL + macro + _WITH_TYPES
        for variant, (text, wanted) in _HIDDEN.items():
            text = text.replace("P(", f"{paste}(") + "\n"
            rows.append(("F57", f"{variant}, {whose}, {where}", {wanted}, judged(source=before + text + _JUDGED).kinds))
        controls.append(judged(source=before + _ORDINARY.replace("P(", f"{paste}(") + _JUDGED))
    name = _HIDDEN["name of a function"][0]
    headers = {**_TYPES, "hidden.h": f"{_OWN_PASTE}{name}\n"}
    source = _XTL + '#include "hidden.h"\n' + _JUDGED
    rows.append(("F57", f"in a header, {where}", {PLACEHOLDER}, judged(source=source, headers=headers).kinds))
    source = _OWN_PASTE + _INJECTED.replace("@", name) + _JUDGED
    rows.append(("F57", f"in a header of the kit, {where}", {PLACEHOLDER}, judged(source=source).kinds))
    # The original has the kit's identifiers as well, each of them selectany.
    controls.append(made_with(stage, f"#define INITGUID\n{_OWN_PASTE}{_XTL}{_JUDGED}", _TARGET, is_ltcg)[1]())
    controls.append(judged(source=f"#include <assert.h>\n\n#if 1\n    #include <xtl.h>\n    #include <ppcintrinsics.h>\n#endif\n{_JUDGED}"))
    source, headers = '#include "loose.h"\n#undef extern\n' + _JUDGED, {"loose.h": _LOOSE}
    program, with_loose = made_with(stage, _NO_EXTRA + source, _TARGET, is_ltcg, headers)
    controls.append(with_loose())
    for variant, (macros, wanted) in _ON_A_LINE.items():
        rows.append(("F57", f"{variant}, {where}", {wanted}, with_loose(source=_OWN_PASTE + macros + source).kinds))
    headers = {**_TYPES, "hidden.h": f"{_OWN_PASTE}{_HIDDEN['type of a header'][0]}\n"}
    source = _XTL + '#include "hidden.h"\n' + _JUDGED
    found = judged(source=source, headers=headers).kinds
    rows.append(("F57", f"type of a header that is not included, {where}", {DUPLICATE_TYPE}, found))


def _by_kit(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    before = "".join(macros for macros, _ in _BY_KIT.values()) + _XTL + "#include <xboxmath.h>\n"
    included, headers = "".join(f'#include "{name}"\n' for name in _BY_KIT), {name: text for name, (_, text) in _BY_KIT.items()}
    program, judged = made_with(stage, before + included + _JUDGED, _TARGET, is_ltcg, headers)
    controls.append(judged())
    for name, (_, text) in _BY_KIT.items():
        source = before + text + _JUDGED
        rows.append(("F57", f"{name} as text of the source, {where}", {"policy"}, judged(source=source).kinds))
    macro = "#define EXTRA_DECL DECLSPEC_SELECTANY int g_n = 0;\n"
    found = judged(source=before + macro + '#include "extra.h"\n' + _JUDGED, headers={"extra.h": "EXTRA_DECL\n"}).kinds
    rows.append(("F57", f"the kit's word from the source, in a header, {where}", {"policy"}, found))


# --- F58 and C36 --------------------------------------------------------------------------------

_OBJECT = """class Own {
public:
    int a, b, c, d, e;
    int get() const;
    void store(__vector4 v);
};
"""
_GET, _STORE = "int Own::get() const { return e; }\n", "?store@Own@@QAAXU__vector4@@@Z"
_CASTS = {
    "cast of C": "*(const int*)((const P(ch, ar)*)this + 16)",
    "reinterpret_cast": "*reinterpret_cast<const int*>(reinterpret_cast<const P(ch, ar)*>(this) + 16)",
    "number through a vector": "*(const int*)((const __vector4*)((P(ch, ar)*)(this) + (16)))",
}
_STORES = {
    "one": "void Own::store(__vector4 v) { __stvx(v, this, 16); }\n",
    "by macros, over lines": """#define LOAD(p) __lvx(p, 16)
#define BOTH(a, b) a; b
void Own::store(__vector4 v)
{
    BOTH(__stvx(LOAD(this), this, 0),
         __stvx(v,
                this, 32));
}
""",
}


def _casts(stage: Stage, is_ltcg: bool, where: str, rows: list[Row], controls: list[Verdict]) -> None:
    before, headers = _XTL + '#include "own.h"\n', {"own.h": _OBJECT}
    program, judged = made_with(stage, before + _GET, "?get@Own@@QBAHXZ", is_ltcg, headers)
    controls.append(judged())
    pastes = {"macro of the project": ("P(", _OWN_PASTE)}
    if stage.compiler.compiler_id == NEW:
        pastes["macro of the kit"] = "__CRT_APPEND(", ""
    for whose, (paste, macro) in pastes.items():
        for variant, cast in _CASTS.items():
            source = before + macro + _GET.replace("return e", f"return {cast.replace('P(', paste)}")
            rows.append(("F58", f"{variant}, {whose}, {where}", {"offset-cast"}, judged(source=source).kinds))
    own = f"#define SELF this\n{_OWN_PASTE}" + '#include "own.h"\n'
    text = _GET.replace("return e", f"return {_CASTS['cast of C'].replace('this', 'SELF')}").strip()
    plain = {"own.h": replaced(_OBJECT, "    void store(__vector4 v);\n", "")}  # the kit's type comes later
    found = judged(source=own + _INJECTED.replace("@", text), headers=plain).kinds
    rows.append(("F58", f"in a header of the kit, {where}", {"offset-cast"}, found))
    for text in _STORES.values():
        controls.append(made_with(stage, before + text, _STORE, is_ltcg, headers)[1]())


KIT_COMPILED = (
    *(partial(of_each, compiler_id, _hidden, "C35") for compiler_id in _OF),
    *(partial(of_each, compiler_id, _by_kit, "C35") for compiler_id in _OF),
    *(partial(of_each, compiler_id, _casts, "C36") for compiler_id in _OF),
    *(partial(of_each, compiler_id, _in_kit, "C34") for compiler_id in _OF),
    partial(of_each, NEW, _pasted, "C34"),  # the kit of 14.00 has no such macro
)
