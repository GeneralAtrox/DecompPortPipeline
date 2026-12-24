"""Edits of one overload that pass for the filling in of another, to reject: `f(float)` beside the
target `f(int)`, whatever hides the difference. The object shows nothing of a function that was put
into its callers, and that it is `inline` may only be said by a declaration of it, far away.

The first go through the real MSVC 6.5 and CodeWarrior GC 2.6. What `overloads` picks is also asked of
texts alone, with symbols that these compilers gave.
"""
from __future__ import annotations

from collections.abc import Callable
from itertools import product
from pathlib import Path
from typing import NamedTuple

from core.overloads import Target
from core.symbol_scopes import symbol_names
from core.symbol_types import symbol_signature
from core.unit_text import bodies, marked

Checks = dict[str, bool]
Refusal = Callable[..., "str | None"]  # `inline_plants.unit_refusal`
_KNOWN = "extern int q(int);\n"
_FREE, _MEMBER = ("?f@@YAHH@Z", "f__Fi"), ("?f@V@@QAEHH@Z", "f__1VFi")  # of MSVC and CodeWarrior
_CONST = ("?f@V@@QBEHH@Z", "f__1VCFi")


class Unit(NamedTuple):
    """`sibling` is the overload, whose `$` is where a worker may write, and `own` the target, with
    a `$` too, for what is `filled` in. `lean` is the header. A compiler without a symbol does not
    take the unit."""

    sibling: str
    own: str
    symbols: tuple[str, str] = _FREE
    lean: str = ""
    filled: str = " * 3"

    def text(self, sibling: str = "", own: str = "") -> str:
        return self.sibling.replace("$", sibling) + self.own.replace("$", own)


_F_FLOAT = "int f(float x) { return (int)x$; }\n"
_F_INT = "int f(int a) { return f(1.5f) + q(a)$; }\n"
_V_FLOAT, _V_INT = _F_FLOAT.replace(" f(", " V::f("), _F_INT.replace("int f(", "int V::f(")
_CLASS = "struct V {{ int n; {} }};\n"
_NAMED = "typedef int MyInt;\ntypedef float MyFloat;\n"
_TAG_V, _OF_TAG = "typedef struct tagV {{ int n; {} }} V;\n", ("?f@tagV@@QAEHH@Z", "f__4tagVFi")
_V_F, _OTHER_F = "int V::f(int a) { return q(a)$; }\n", "int Other::f(int a) { return a$; }\n"
_X = "template<class T> struct X { T* p; int f(int a); };\ntypedef int Fn(int);\nstruct S { int n; };\n"
_X_CHAR = "template<> int X<char>::f(int a) { return a$; }\n"


def _of_type(parameter: str, value: str, *symbols: str) -> Unit:
    own = f"int f({parameter}) {{ return f(1.5f) + q({value})$; }}\n"
    return Unit(_F_FLOAT, own, symbols, f"{_X}int f(float x);\n")


def _of_instance(argument: str, *symbols: str) -> Unit:
    own = f"template<> int X<{argument}>::f(int a) {{ X<char> x; return x.f(a) + q(a)$; }}\n"
    return Unit(_X_CHAR, own, symbols, _X)


UNITS = {
    "a member that its class says is `inline`": Unit(
        _V_FLOAT, _V_INT, _MEMBER, _CLASS.format("inline int f(float x); int f(int a);")
    ),
    "a member that its class says is `inline`, of a named type": Unit(
        _V_FLOAT.replace("float x", "MyFloat x"), _V_INT, _MEMBER,
        _NAMED + _CLASS.format("inline int f(MyFloat x); int f(int a);"),
    ),
    "a member": Unit(_V_FLOAT, _V_INT, _MEMBER, _CLASS.format("int f(float x); int f(int a);")),
    "a member without the `const`": Unit(
        "int V::f(int a) { return n$; }\n",
        "int V::f(int a) const { return ((V*)this)->f(a) + q(a)$; }\n",
        _CONST, _CLASS.format("inline int f(int a); int f(int a) const;"),
    ),
    "one that is declared `static inline` first": Unit(
        f"static inline int f(float x);\n{_F_FLOAT}", _F_INT
    ),
    "one that is declared `static inline` first, of a named type": Unit(
        f"{_NAMED}static inline int f(MyFloat x);\n{_F_FLOAT.replace('float x', 'MyFloat x')}", _F_INT
    ),
    "one that others can see": Unit(_F_FLOAT, _F_INT),
    "one beside a target of a named type": Unit(
        _NAMED + _F_FLOAT, _F_INT.replace("int a", "MyInt a")
    ),
    "one of a named type beside a target of another": Unit(
        _NAMED + _F_FLOAT.replace("float x", "MyFloat x"), _F_INT.replace("int a", "MyInt a")
    ),
    "one with two parameters": Unit(
        "int f(int a, int b) { return a + b$; }\n", "int f(int a) { return f(a, 2) + q(a)$; }\n"
    ),
    "one that takes a pointer": Unit(
        "int f(int* a) { return *a$; }\n", "int f(int a) { return f(&a) + q(a)$; }\n"
    ),
    "a member of another class that gives the target's, and whose name is a type elsewhere": Unit(
        "tagV Other::f(int a) { tagV r; r.n = a$; return r; }\n",
        "int V::f(int a) { Other o; return o.f(a).n + q(a)$; }\n", _OF_TAG,
        "namespace N { typedef int Other; }\nstruct Other { inline struct tagV f(int a); };\n"
        + _TAG_V.format("int f(int a);"),
    ),
    "a function of a namespace beside a member of a class with a tag": Unit(
        _OTHER_F, _V_F, _OF_TAG, "namespace Other { int f(int a); }\n" + _TAG_V.format("int f(int a);")
    ),
    "a member of a class with two `__declspec`": Unit(
        _OTHER_F, _V_F, (_OF_TAG[0], ""), _TAG_V.format("int f(int a);")
        + "struct __declspec(novtable) __declspec(dllexport) Other { int f(int a); };\n",
    ),
    "a member of the class of the same name outside of a renamed namespace": Unit(
        "int U::f(int a) { return a$; }\n", "int L::U::f(int a) { return q(a)$; }\n",
        ("?f@U@M@@QAEHH@Z", "f__Q21M1UFi"),
        "namespace M { struct U { int f(int a); }; }\nnamespace L = M;\nstruct U { int f(int a); };\n",
    ),
    "one beside a target that takes a `const` array": _of_type(
        "const int (&a)[4]", "a[0]", "?f@@YAHAAY03$$CBH@Z", "f__FRA4_Ci"
    ),
    "one beside a target that takes `const` arrays": _of_type(
        "const int a[][3]", "a[0][1]", "?f@@YAHQAY02$$CBH@Z", "f__FPA3_Ci"
    ),
    "one beside a target that takes an instance for a `const` type": _of_type(
        "X<const int>* a", "*a->p", "?f@@YAHPAU?$X@$$CBH@@@Z", "f__FP5X<Ci>"
    ),
    "one beside a target that takes an instance for an array": _of_type(
        "X<int[4]>* a", "(*a->p)[1]", "?f@@YAHPAU?$X@$$BY03H@@@Z", "f__FP7X<A4_i>"
    ),
    "one beside a target that takes an instance for a function": _of_type(
        "X<Fn>* a", "(int)a->p", "?f@@YAHPAU?$X@$$A6AHH@Z@@@Z", "f__FP7X<Fi_i>"
    ),
    "one beside a target that takes an instance for a `const` pointer": _of_type(
        "X<int* const>* a", "**a->p", "?f@@YAHPAU?$X@QAH@@@Z", "f__FP6X<CPi>"
    ),
    "one beside a target that takes a pointer to a `const` pointer to a member": _of_type(
        "int S::* const* a", "(int)a", "?f@@YAHPBQQS@@H@Z", "f__FPCM1Si"
    ),
    "a member of another instance than that for a `const` type": _of_instance(
        "const int", "?f@?$X@$$CBH@@QAEHH@Z", "f__5X<Ci>Fi"
    ),
    "a member of another instance than that for an array": _of_instance(
        "int[4]", "?f@?$X@$$BY03H@@QAEHH@Z", "f__7X<A4_i>Fi"
    ),
    "a member that another instance defines in its class": Unit(
        "template<> struct Y<char> { int n; int f(int a) { return a$; } };\n",
        "template<> struct Y<int> { int n; int f(int a) { Y<char> y; return y.f(a) + q(a)$; } };\n"
        "typedef int (Y<int>::*Pf)(int);\nPf g() { return &Y<int>::f; }\n",
        ("?f@?$Y@H@@QAEHH@Z", "f__4Y<i>Fi"), "template<class T> struct Y { int n; };\n",
    ),
    # Each type has two meanings, so what tells them is that the target is no `static`.
    "a `static` one that only the target will call": Unit(
        "static int f(B::U x) { return q((int)x) + 1$; }\n", "int f(A::T a) { return 0$; }\n",
        lean="namespace A { typedef int T; typedef char U; }\n"
        "namespace B { typedef float U; typedef short T; }\n",
        filled=" + f(1.5f) + f((float)q(a))",
    ),
}  # fmt: skip


def _unit_plants(refusal: Refusal, compilers: tuple[str, ...]) -> tuple[Checks, Checks]:
    faults: Checks = {}
    controls: Checks = {}
    for (what, unit), (index, compiler), has_object in product(
        UNITS.items(), enumerate(compilers), (True, False)
    ):
        if not unit.symbols[index]:
            continue

        def why(before: str, after: str) -> str | None:
            found = refusal(
                compiler, after, before, has_object=has_object, lean=_KNOWN + unit.lean,
                symbol=unit.symbols[index],
            )  # fmt: skip
            if found and not found.startswith(("the source also defines", "the source changes")):
                raise ValueError(f"{compiler}: {what}: refused for another reason: {found}")
            return found

        told = f"{compiler}: {what}{'' if has_object else ', from the texts'}"
        faults[f"an overload changed: {told}"] = why(unit.text(), unit.text(" + 7")) is None
        controls[f"the target changed beside an overload: {told}"] = (
            why(unit.text(), unit.text("", unit.filled)) is None
        )
    return faults, controls


# --- which one it is --------------------------------------------------------------------------

_TYPES = (
    "typedef struct { int n; } An; typedef struct tagT { int n; } T, *PT; enum E { Z };"
    " typedef unsigned long DWORD; typedef const char* LPCSTR; typedef int (*CB)(int, An*);"
    " typedef DWORD HANDLE; typedef int BOOL; struct S { int n; };\n"
    " struct UA { struct D { int f(); }; }; struct UB { struct D { int f(); }; }; namespace N { struct S {}; }"
    " template<class T> struct X {}; typedef X<PT> XP; typedef int Fn(int); typedef int A4[4];"
    " template<class T, class U> struct Y {};\n"
)
# Functions, each with its number for a body, and which of them each symbol is; 0 for none.
_PICKS: tuple[tuple[str, dict[str, int]], ...] = (
    ("int f(An* a) {1;} int f(T* a) {2;} int f(PT a, BOOL b) {3;} int f(E a) {4;}", {
        "?f@@YAHPAUAn@@@Z": 1, "?f@@YAHPAUtagT@@@Z": 2, "?f@@YAHPAUtagT@@H@Z": 3,
        "?f@@YAHW4E@@@Z": 4, "f__FP2An": 1, "f__FP4tagTi": 3, "f__F1E": 4,
    }),
    ("int f(LPCSTR a) {1;} int f(char* a) {2;} int f(DWORD d) {3;} int f(HANDLE* h) {4;}", {
        "?f@@YAHPBD@Z": 1, "?f@@YAHPAD@Z": 2, "?f@@YAHK@Z": 3, "f__FPUl": 4, "f__FPCc": 1,
    }),
    ("int f(CB a) {1;} int f(int (*a)(int)) {2;} int f(int a[4]) {3;} int f(int a[][3]) {4;}", {
        "?f@@YAHP6AHHPAUAn@@@Z@Z": 1, "?f@@YAHP6AHH@Z@Z": 2, "?f@@YAHQAH@Z": 3,
        "?f@@YAHQAY02H@Z": 4, "f__FPFiP2An_i": 1, "f__FPA3_i": 4,
    }),
    ("int f(N::S* a) {1;} int f(S* a) {2;} int f(::S& a) {3;} int f(const S& a, ...) {4;}", {
        "?f@@YAHPAUS@N@@@Z": 1, "?f@@YAHPAUS@@@Z": 2, "?f@@YAHAAUS@@@Z": 3, "f__FRC1Se": 4,
        "f__FPQ21N1S": 1,
    }),
    ("int f(X<int>* a) {1;} int f(X<char>* a) {2;} int f(XP* a) {3;}", {
        "?f@@YAHPAU?$X@H@@@Z": 1, "f__FP4X<c>": 2, "f__FP9X<P4tagT>": 3,
    }),
    ("template<> int h<int>(int a) {1;} template<> int h<char>(char a) {2;} int h(int a) {3;}", {
        "?h@@YAHD@Z": 2, "h<i>__Fi": 1, "h__Fi": 3,
    }),
    ("template<> int z<int>() {1;} template<> int z<char>() {2;}", {"z<i>__Fv": 1, "z<c>__Fv": 2}),
    ("S::operator int() {1;} S::operator const char*() const {2;} S::S(int a) : n(a) {3;}"
     " S::S(float a) {4;} S::~S() {5;} S& S::operator+=(int a) {6;} S& S::operator+=(float a) {7;}", {
        "??BS@@QAEHXZ": 1, "??BS@@QBEPBDXZ": 2, "??0S@@QAE@H@Z": 3, "??0S@@QAE@M@Z": 4,
        "??1S@@QAE@XZ": 5, "??YS@@QAEAAU0@M@Z": 7, "__opi__1SFv": 1, "__opPCc__1SCFv": 2,
        "__ct__1SFi": 3, "__dt__1SFv": 5, "__apl__1SFf": 7,
    }),
    ("S::S() {1;} S::~S() {2;}", {"??0S@@QAE@XZ": 1, "??1S@@QAE@XZ": 2, "__ct__1SFv": 1}),
    ("int UA::D::f() {1;} int UB::D::f() {2;} D::D() {3;}", {
        "?f@D@UA@@QAEHXZ": 1, "?f@D@UB@@QAEHXZ": 2, "f__Q22UB1DFv": 2,
    }),
    ("int f(int (S::*a)()) {1;} int f(int (*a)()) {2;}", {
        "?f@@YAHP8S@@AEHXZ@Z": 1, "?f@@YAHP6AHXZ@Z": 2, "f__FM1SFPCvPv_i": 1,
    }),
    # The function is not there: nothing else, such as a constructor, is taken for it.
    ("S::S(int a = k(1)) : n(l(1)) {1;} int S::m() {2;}", {
        "?k@S@@QAEHH@Z": 0, "?l@S@@QAEHH@Z": 0,
        "?m@D@UA@@QAEHXZ": 0, "?f@S@@QAEHXZ": 0, "m__Q22UA1DFv": 0, "_g": 0, "_m": 0,
    }),
    ("int (((f)))(int a) {1;} int ((f(float a))) {2;} int (*f(char a))(int) {3;}", {
        "?f@@YAHH@Z": 1, "?f@@YAHM@Z": 2, "?f@@YAP6AHH@ZD@Z": 3,
    }),
    ('extern "C" int f(int a); int f(int a) {1;} int f(float a) {2;}', {"_f": 1, "?f@@YAHM@Z": 2}),
    ("int f(Lost a) {1;} int f(int a) {2;}", {"?f@@YAHH@Z": 2, "?f@@YAHM@Z": 1}),
    # Neither type is declared, so it can't be told. A public function is no `inline` one.
    ("int f(Lost a) {1;} int f(Gone a) {2;}", {"?f@@YAHH@Z": 0}),
    ("constexpr int f(Lost a); int f(Lost a) {1;} int f(Gone a) {2;}", {"?f@@YAHH@Z": 2}),
    ("int f(const int (&a)[4]) {1;} int f(const int a[][3]) {2;} int f(int (&a)[4]) {3;}"
     " int f(int a[][3]) {4;} int f(int a, const int (*b)[4], const int (*c)[4]) {5;}", {
        "?f@@YAHAAY03$$CBH@Z": 1, "?f@@YAHQAY02$$CBH@Z": 2, "?f@@YAHAAY03H@Z": 3, "?f@@YAHQAY02H@Z": 4,
        "?f@@YAHHPAY03$$CBH0@Z": 5, "f__FRA4_Ci": 1, "f__FPA3_Ci": 2,
    }),
    ("int f(X<const int>* a) {1;} int f(X<volatile int>* a) {2;} int f(X<int[4]>* a) {3;}"
     " int f(X<const A4>* a) {4;} int f(X<int(int)>* a) {5;} int f(X<int>* a) {6;}"
     " int f(X<int* const>* a) {7;} int f(X<int*>* a) {8;} int f(X<const S>* a) {9;}", {
        "?f@@YAHPAU?$X@$$CBH@@@Z": 1, "?f@@YAHPAU?$X@$$CCH@@@Z": 2, "?f@@YAHPAU?$X@$$BY03H@@@Z": 3,
        "?f@@YAHPAU?$X@$$BY03$$CBH@@@Z": 4, "?f@@YAHPAU?$X@$$A6AHH@Z@@@Z": 5, "?f@@YAHPAU?$X@H@@@Z": 6,
        "?f@@YAHPAU?$X@QAH@@@Z": 7, "?f@@YAHPAU?$X@PAH@@@Z": 8, "?f@@YAHPAU?$X@$$CBUS@@@@@Z": 9,
        "f__FP5X<Ci>": 1, "f__FP7X<A4_i>": 3, "f__FP7X<Fi_i>": 5, "f__FP6X<CPi>": 7,
    }),
    # A digit stands for what the function took, never for an argument of the template.
    ("int f(Y<char*, int (*)(int*, char*)>* a) {1;} int f(Y<char*, int (*)(int*, int*)>* a) {2;}", {
        "?f@@YAHPAU?$Y@PADP6AHPAH0@Z@@@Z": 2,
    }),
    ("template<> int X<const int>::f(int a) {1;} template<> int X<int>::f(int a) {2;}"
     " template<> int X<int[4]>::f(int a) {3;} template<> int X<Fn>::f(int a) {4;}"
     " template<> int X<int S::*>::f(int a) {5;}", {
        "?f@?$X@$$CBH@@QAEHH@Z": 1, "?f@?$X@H@@QAEHH@Z": 2, "?f@?$X@$$BY03H@@QAEHH@Z": 3,
        "?f@?$X@$$A6AHH@Z@@QAEHH@Z": 4, "?f@?$X@PQS@@H@@QAEHH@Z": 5, "f__5X<Ci>Fi": 1,
    }),
    ("template<> struct X<int> { int f(int a) {1;} }; template<> struct X<char> { int f(int a) {2;} };", {
        "?f@?$X@H@@QAEHH@Z": 1, "?f@?$X@D@@QAEHH@Z": 2, "f__4X<c>Fi": 2, "?f@?$X@F@@QAEHH@Z": 0,
    }),
    ("int f(int S::* a, int b) {1;} int f(int S::* const* a) {2;} int f(int (*a)(int)) {3;}", {
        "?f@@YAHPQS@@HH@Z": 1, "?f@@YAHPBQQS@@H@Z": 2, "f__FPCM1Si": 2,
    }),
    # What stands around a function is only its own, whatever else its head names.
    ("typedef struct tagV { int n; } V; namespace Other {} V Other::f(int a) {1;} int V::f(int a) {2;}"
     " int Other::f(V* a) {3;}", {
        "?f@tagV@@QAEHH@Z": 2, "f__4tagVFi": 2, "?f@Other@@YA?AUtagV@@H@Z": 1, "?f@tagV@@QAEHPAU1@@Z": 0,
    }),
    ("namespace N { typedef int Other; typedef struct tagV { int n; } V; struct Z { int g(tagV* a) {3;} }; }"
     " struct Other {}; N::V Other::f(int a) {1;} int N::V::f(int a) {2;}", {
        "?f@tagV@N@@QAEHH@Z": 2, "?f@Other@@QAE?AUtagV@N@@H@Z": 1, "f__Q21N4tagVFi": 2,
        "?g@tagV@N@@QAEHPAU12@@Z": 0,
    }),
    ("struct __declspec(align(8)) __declspec(novtable) Other {}; int Other::f(int a) {1;}", {
        "?f@tagV@@QAEHH@Z": 0, "?f@Other@@QAEHH@Z": 1,
    }),
    ("struct W { friend int f(int a) {1;} }; namespace N { namespace { int f(int a) {2;} } }", {
        "?f@@YAHH@Z": 1, "f__Q21N18@unnamed@work_cpp@Fi": 2,
    }),
    ('namespace N { extern "C" int f(int a) {1;} } int S::f(int a) {2;}', {"_f": 1, "f": 1}),
)  # fmt: skip


def _picked(own: str, symbol: str) -> int:
    parts = ((False, _TYPES.encode()), (True, own.encode()))
    found = [body for code in marked(parts) for body, *_ in bodies(code)]
    chosen = Target(symbol, parts, is_public=True).among(found)
    return int(chosen.text.rpartition("{")[2].strip(";} ")) if chosen else 0


# Of MSVC 6.5, but for the last: only a later one names a function type with a `const` behind it.
_READ = {
    "?f@@YAHAAY03$$CBH@Z": ("f",), "?f@@YAHPAU?$X@$$CDH@@@Z": ("f",), "?f@@YAHPAY112$$CBUS@@@Z": ("f",),
    "?f@@YAHPAU?$Box@$$BY03H@@@Z": ("f",), "?f@?$X@$$BY03$$CBH@@QAEHH@Z": ("X", "f"),
    "?f@?$X@$$CBH@@QAEHH@Z": ("X", "f"), "?f@?$X@PQS@@H@@QAEHH@Z": ("X", "f"),
    "?f@?$X@P8S@@AEHH@Z@@QAEHH@Z": ("X", "f"), "?f@?$X@$$A6AHH@Z@@QAEHH@Z": ("X", "f"),
    "?f@?$X@$$A8@@BAHH@Z@@QAEHH@Z": ("X", "f"),
}  # fmt: skip


def overload_plants(refusal: Refusal, compilers: tuple[str, ...]) -> tuple[Checks, Checks]:
    faults, controls = _unit_plants(refusal, compilers)
    controls |= {
        f"the symbol {symbol} is read whole": symbol_signature(symbol) is not None
        and symbol_names(symbol)[0].path == path
        for symbol, path in _READ.items()
    }  # fmt: skip
    controls |= {
        f"the function of {symbol} in `{own}`": _picked(own, symbol) == number
        for own, wanted in _PICKS for symbol, number in wanted.items()
    }  # fmt: skip
    return faults, controls


def overload_check_plants(checked: Refusal, folder: Path) -> tuple[Checks, Checks]:
    """The same through the check of a wave, `inline_plants._checked`."""
    unit = UNITS["one that is declared `static inline` first"]
    before = f'#include "lean_context.h"\n{unit.text()}'
    faulty, filled = (before.replace(unit.text(), unit.text(*one)) for one in ((" + 7",), ("", " * 3")))
    return {
        "the check of a unit with an overload changed": checked(folder / "f", faulty, before) is None
    }, {"the check of a unit with an overload": checked(folder / "c", filled, before) is None}
