"""Units and texts for `overload_plants` whose types have a qualifier that is not where it is written, as that of
an array, a reference or a function, or that come from what a template is for some arguments: under its
qualified name, or by a mere `template<>` ahead of a member. The rival is an `inline` overload.
"""
from __future__ import annotations

from core.cxx.overload_cases import OPEN, Unit

_RIVAL = "inline int f(Id<float>::Q x) { return (int)x$; }\n"
_OF_BOX = "template<> inline int Box<{}>::f(Id<float>::Q x) {{ return (int)x$; }}\n"
_OWN = "{{ return f(1.5f) + q({})$; }}\n"
_X = "template<class T> struct X { int n; };\ntypedef int& IntRef;\ntypedef int Fn(int);\ninline int f(float x);\n"
_I = "template<class T> struct I { typedef float P; };\n"
_INT = ("?f@@YAHH@Z", "f__Fi")


def _of_array(taken: str, used: str, argument: str, given: str, *symbols: str) -> Unit:
    """A member of a class template that takes an array of its parameter, for a qualified type. As the target
    is open too, the rival is none that may be meant."""
    return Unit(
        _OF_BOX.format(argument).replace("Id<float>::Q", "float"),
        f"template<class T> int Box<T>::f({taken}) {_OWN.format(used)}"
        f"typedef int (Box<{argument}>::*Pf)({given});\nPf use_f() {{ return &Box<{argument}>::f; }}\n",
        symbols, f"{OPEN}{_X}template<class T> struct Box {{ int n; inline int f(float x); int f({taken}); }};\n",
    )


def _of_type(taken: str, used: str, *symbols: str, lean: str = "") -> Unit:
    return Unit(_RIVAL, f"int f({taken}) {_OWN.format(used)}", symbols, f"{OPEN}{_X}{lean}")


def _of_name(name: str, around: str, own: str, is_for_msvc: bool = True) -> Unit:
    """One that takes what a template is for a number that its own parameter makes 1, under a qualified name."""
    byte = "template<{} A> struct Byte {{ typedef float P; }};\n"
    return _of_type(
        f"{own}::Byte<1>::P a", "a", _INT[0] * is_for_msvc, _INT[1], lean=byte.format("int")
        + around.format(byte.format("unsigned char")) + f"template<> struct {name}::Byte<257> {{ typedef int P; }};\n",
    )


def _of_member(members: str, own: str, symbol: str, more: str = "", around: str = "{}") -> Unit:
    """An instance of a member that is a template, as CodeWarrior has it; MSVC 6.5 takes none."""
    box = around.format(f"template<class T> struct Box {{ T n; inline int f(float x); {members} }};")
    return Unit(
        _OF_BOX.format("int"), f"template<> int {own} {_OWN.format('(int)a')}", ("", symbol), f"{OPEN}{box}\n{more}"
    )


_MAKER = "template<class U> int f(U a);"
SPECIAL = {
    "a member of an instance for a `const` type, of an array": _of_array(
        "T (&a)[4]", "a[0]", "const int", "const int (&)[4]", "?f@?$Box@$$CBH@@QAEHAAY03$$CBH@Z", "f__7Box<Ci>FRA4_Ci"
    ),
    "a member of an instance for a `volatile` type, of an array of arrays": _of_array(
        "T (*a)[2][4]", "a[0][0][0]", "volatile int", "volatile int (*)[2][4]",
        "?f@?$Box@$$CCH@@QAEHPAY113$$CCH@Z", "f__7Box<Vi>FPA2_A4_Vi",
    ),
    "a member of an instance for a `volatile` type, of a `const` array": _of_array(
        "const T (&a)[4]", "a[0]", "volatile int", "const volatile int (&)[4]",
        "?f@?$Box@$$CCH@@QAEHAAY03$$CDH@Z", "f__7Box<Vi>FRA4_CVi",
    ),
    "a member of an instance for a `const` type, of an instance for an array": _of_array(
        "X<T[4]>* a", "a->n", "const int", "X<const int[4]>*",
        "?f@?$Box@$$CBH@@QAEHPAU?$X@$$BY03$$CBH@@@Z", "f__7Box<Ci>FP8X<A4_Ci>",
    ),
    "one that takes what a template is for any array, for a `const` one": _of_type(
        "I<const int[4]>::P a", "a", "", _INT[1], lean=f"{_I}template<class T> struct I<T[4]> {{ typedef int P; }};\n"
    ),
    "one that takes what a template is for any array, for a `const` one of a typedef": _of_type(
        "I<const A4>::P a", "a", "", _INT[1],
        lean=f"typedef int A4[4];\n{_I}template<class T> struct I<T[4]> {{ typedef int P; }};\n",
    ),
    "one that takes an instance for a `const` reference": _of_type(
        "X<const IntRef>* a", "a->n", "?f@@YAHPAU?$X@AAH@@@Z", "f__FP5X<Ri>"
    ),
    "one that takes what a template is for a `const` reference": _of_type(
        "I<const IntRef>::P a", "a", *_INT, lean=f"{_I}template<> struct I<int&> {{ typedef int P; }};\n"
    ),
    "one that takes an instance for a `const` function": _of_type(
        "X<const Fn>* a", "a->n", "?f@@YAHPAU?$X@$$A6AHH@Z@@@Z", "f__FP8X<CFi_i>"
    ),
    "one that takes what a template is for a `const` function": _of_type(
        "I<const Fn>::P a", "a", _INT[0], "", lean=f"{_I}template<> struct I<Fn> {{ typedef int P; }};\n"
    ),
    "one that takes a pointer to a `const` function": _of_type(
        "const Fn* a", "(int)a", "?f@@YAHP6AHH@Z@Z", "f__FPCFi_i"
    ),
    "one that takes what a template of a namespace is for some number": _of_name("N", "namespace N {{ {} }}\n", "N"),
    "one that takes what a template of a renamed namespace is for some number": _of_name(
        "L", "namespace N {{ {} }}\nnamespace L = N;\n", "N"
    ),
    "one that takes what a template of a class is for some number": _of_name(
        "Outer", "struct Outer {{ {} }};\n", "Outer", False
    ),
    "a member of an instance that is one of a template itself": _of_member(
        _MAKER, "Box<int>::f(int a)", "f<i>__6Box<i>Fi"
    ),
    "a member of an instance that is one of a template itself, beside another member": _of_member(
        f"{_MAKER} int f(char* a);", "Box<int>::f(int a)", "f<i>__6Box<i>Fi"
    ),
    "a member of an instance in a namespace that is one of a template itself": _of_member(
        _MAKER, "BoxInt::f(int a)", "f<i>__Q21N6Box<i>Fi", "typedef N::Box<int> BoxInt;\nusing N::Box;\n",
        "namespace N {{ {} }}",
    ),
    "a member of an instance beside one that is a template": _of_member(
        f"{_MAKER} int f(int a);", "Box<int>::f(int a)", "f__6Box<i>Fi"
    ),
}  # fmt: skip
# As in `overload_picks`.
OF_SPECIAL: tuple[tuple[str, dict[str, int]], ...] = (
    # The qualifiers of an array are those of what it holds, which an open `T` may have.
    ("template<class T> struct Box { int f(T (&a)[4]); int f(char* a); }; template<class T> int Box<T>::f(T "
     "(&a)[4]) {1;} template<class T> int Box<T>::f(char* a) {2;} template struct Box<const int>; template "
     "struct Box<int>;", {
        "?f@?$Box@$$CBH@@QAEHPAD@Z": 2, "?f@?$Box@$$CBH@@QAEHAAY03$$CBH@Z": 1, "?f@?$Box@H@@QAEHPAD@Z": 2,
        "?f@?$Box@H@@QAEHAAY03H@Z": 1, "f__7Box<Ci>FRA4_Ci": 1, "f__7Box<Ci>FPc": 2, "f__6Box<i>FRA4_i": 1,
        "f__6Box<i>FPc": 2,
    }),
    ("template<class T> struct Box { int f(T (*a)[2][4]); int f(T (*a)[4][2]); }; template<class T> int "
     "Box<T>::f(T (*a)[2][4]) {1;} template<class T> int Box<T>::f(T (*a)[4][2]) {2;} template struct "
     "Box<volatile int>; template struct Box<const volatile int>;", {
        "?f@?$Box@$$CCH@@QAEHPAY131$$CCH@Z": 2, "?f@?$Box@$$CCH@@QAEHPAY113$$CCH@Z": 1,
        "?f@?$Box@$$CDH@@QAEHPAY131$$CDH@Z": 2, "?f@?$Box@$$CDH@@QAEHPAY113$$CDH@Z": 1, "f__7Box<Vi>FPA2_A4_Vi":
        1, "f__7Box<Vi>FPA4_A2_Vi": 2, "f__8Box<CVi>FPA2_A4_CVi": 1, "f__8Box<CVi>FPA4_A2_CVi": 2,
    }),
    ("template<class T> struct Box { int f(X<T[4]>* a); int f(char* a); }; template<class T> int "
     "Box<T>::f(X<T[4]>* a) {1;} template<class T> int Box<T>::f(char* a) {2;} template struct Box<const int>;", {
        "?f@?$Box@$$CBH@@QAEHPAD@Z": 2, "?f@?$Box@$$CBH@@QAEHPAU?$X@$$BY03$$CBH@@@Z": 1,
        "f__7Box<Ci>FP8X<A4_Ci>": 1, "f__7Box<Ci>FPc": 2,
    }),
    ("template<class T> struct Box { int f(const T (&a)[4]); int f(T (&a)[4]); }; template<class T> int "
     "Box<T>::f(const T (&a)[4]) {1;} template<class T> int Box<T>::f(T (&a)[4]) {2;} template struct Box<int>; "
     "template struct Box<volatile int>;", {
        "?f@?$Box@H@@QAEHAAY03H@Z": 2, "?f@?$Box@H@@QAEHAAY03$$CBH@Z": 1, "?f@?$Box@$$CCH@@QAEHAAY03$$CCH@Z": 2,
        "?f@?$Box@$$CCH@@QAEHAAY03$$CDH@Z": 1, "f__6Box<i>FRA4_Ci": 1, "f__6Box<i>FRA4_i": 2,
        "f__7Box<Vi>FRA4_CVi": 1, "f__7Box<Vi>FRA4_Vi": 2,
    }),
    ("template<class T> struct Box { int f(const volatile T (&a)[4]); int f(const T (&a)[4]); }; template<class "
     "T> int Box<T>::f(const volatile T (&a)[4]) {1;} template<class T> int Box<T>::f(const T (&a)[4]) {2;} "
     "template struct Box<int>;", {
        "?f@?$Box@H@@QAEHAAY03$$CBH@Z": 2, "?f@?$Box@H@@QAEHAAY03$$CDH@Z": 1, "f__6Box<i>FRA4_CVi": 1,
        "f__6Box<i>FRA4_Ci": 2,
    }),
    ("template<class T> int f(T (&a)[4]) {1;} template<class T> int f(const T (&a)[4]) {2;} template int f(int "
     "(&a)[4]);", {
        "?f@@YAHAAY03H@Z": 1, "f<i>__FRA4_i": 1,
    }),
    ("template<class T> int f(T (&a)[4]) {1;} template<class T> int f(char* a, T b) {2;} template int f(const "
     "int (&a)[4]);", {
        "f<Ci>__FRA4_Ci": 1,
    }),
    # The same for what a partial specialization is for, whose length CodeWarrior does not mind.
    ("template<class T> struct I { typedef float P; }; template<class T> struct I<T[4]> { typedef int P; }; int "
     "f(I<const int[4]>::P a) {1;} int f(char* a) {2;} int g(I<const A4>::P a) {3;} int g(char* a) {4;} int "
     "h(I<int*>::P a) {5;} int h(char* a) {6;}", {
        "f__Fi": 1, "f__FPc": 2, "g__Fi": 3, "g__FPc": 4, "h__Ff": 5, "h__FPc": 6,
    }),
    ("template<class T> struct I { typedef float P; }; template<class T> struct I<T[2][4]> { typedef int P; }; "
     "int f(I<const int[2][4]>::P a) {1;} int f(char* a) {2;}", {
        "f__Fi": 1, "f__FPc": 2,
    }),
    ("template<class T> struct I { typedef float P; }; template<class T> struct I<const T[4]> { typedef int P; "
     "}; int f(I<const volatile int[4]>::P a) {1;} int f(char* a) {2;} int g(I<int[4]>::P a) {3;} int g(int a) "
     "{4;}", {
        "f__Fi": 1, "f__FPc": 2, "g__Ff": 3, "g__Fi": 4,
    }),
    ("template<class T> struct I { typedef float P; }; template<> struct I<const int[4]> { typedef int P; }; int"
     " f(I<const int[4]>::P a) {1;} int f(char* a) {2;} int g(I<int[4]>::P a) {3;} int g(int a) {4;} int "
     "h(I<volatile int[4]>::P a) {5;} int h(int a) {6;}", {
        "?f@@YAHH@Z": 1, "?f@@YAHPAD@Z": 2, "?g@@YAHM@Z": 3, "?g@@YAHH@Z": 4, "?h@@YAHM@Z": 5, "?h@@YAHH@Z": 6,
        "f__Fi": 1, "f__FPc": 2, "g__Ff": 3, "g__Fi": 4, "h__Ff": 5, "h__Fi": 6,
    }),
    ("template<class T> struct I { typedef float P; }; template<class T> struct I<T[4]> { typedef int P; }; int "
     "f(I<int[5]>::P a) {1;} int f(char* a) {2;}", {
        "f__Fi": 1, "f__FPc": 2,
    }),
    # A reference has no qualifiers, but for a `const T` of CodeWarrior. Those of a function MSVC 6.5 drops.
    ("typedef int& R; typedef const R CR; int f(X<const R>* a) {1;} int f(X<int>* a) {2;} int f(X<CR>* a, int b)"
     " {3;} int f(const CR a, int b) {4;}", {
        "?f@@YAHPAU?$X@AAH@@@Z": 1, "?f@@YAHPAU?$X@H@@@Z": 2, "?f@@YAHPAU?$X@AAH@@H@Z": 3, "?f@@YAHAAHH@Z": 4,
        "f__FP5X<Ri>": 1, "f__FP4X<i>": 2, "f__FP5X<Ri>i": 3, "f__FRii": 4,
    }),
    ("typedef int& R; template<class T> struct I { typedef float P; }; template<> struct I<int&> { typedef int "
     "P; }; int f(I<const R>::P a) {1;} int f(float a) {2;} int g(I<const int>::P a) {3;} int g(int a) {4;}", {
        "?f@@YAHH@Z": 1, "?f@@YAHM@Z": 2, "?g@@YAHM@Z": 3, "?g@@YAHH@Z": 4, "f__Fi": 1, "f__Ff": 2, "g__Ff": 3,
        "g__Fi": 4,
    }),
    ("template<class T> struct J { typedef const T Q; typedef X<const T> P; }; int f(J<int&>::Q a) {1;} int "
     "f(J<int&>::P* a) {2;} int f(char* a) {3;}", {
        "?f@@YAHAAH@Z": 1, "?f@@YAHPAU?$X@AAH@@@Z": 2, "?f@@YAHPAD@Z": 3, "f__FRi": 1, "f__FP6X<CRi>": 2,
        "f__FPc": 3,
    }),
    ("int f(X<const Fn>* a) {1;} int f(X<Fn>* a, int b) {2;} int f(X<int>* a) {3;} int g(X<const volatile Fn>* "
     "a) {4;} int g(X<const int>* a) {5;}", {
        "?f@@YAHPAU?$X@$$A6AHH@Z@@@Z": 1, "?f@@YAHPAU?$X@$$A6AHH@Z@@H@Z": 2, "?f@@YAHPAU?$X@H@@@Z": 3,
        "?g@@YAHPAU?$X@$$A6AHH@Z@@@Z": 4, "?g@@YAHPAU?$X@$$CBH@@@Z": 5, "f__FP8X<CFi_i>": 1, "f__FP7X<Fi_i>i":
        2, "f__FP4X<i>": 3, "g__FP9X<CVFi_i>": 4, "g__FP5X<Ci>": 5,
    }),
    ("int f(const Fn* a) {1;} int f(char* a) {2;} int g(const Fn& a) {3;} int g(char* a) {4;} int h(const Fn a) "
     "{5;} int h(char* a) {6;}", {
        "?f@@YAHP6AHH@Z@Z": 1, "?f@@YAHPAD@Z": 2, "?g@@YAHA6AHH@Z@Z": 3, "?g@@YAHPAD@Z": 4, "?h@@YAHP6AHH@Z@Z":
        5, "?h@@YAHPAD@Z": 6, "f__FPCFi_i": 1, "f__FPc": 2, "g__FRCFi_i": 3, "g__FPc": 4, "h__FPCFi_i": 5,
        "h__FPc": 6,
    }),
    ("template<class T> struct I { typedef float P; }; template<> struct I<Fn> { typedef int P; }; int f(I<const"
     " Fn>::P a) {1;} int f(char* a) {2;} typedef int Gn(char); int g(I<const Gn>::P a) {3;} int g(int a) {4;}", {
        "?f@@YAHH@Z": 1, "?f@@YAHPAD@Z": 2, "?g@@YAHM@Z": 3, "?g@@YAHH@Z": 4, "f__Ff": 1, "f__FPc": 2, "g__Ff":
        3, "g__Fi": 4,
    }),
    # Which template a qualified name is that of tells what becomes of its arguments.
    ("template<int A> struct Byte { typedef float P; }; namespace M { template<unsigned char A> struct Byte { "
     "typedef float P; }; } template<> struct M::Byte<257> { typedef int P; }; int f(M::Byte<1>::P a) {1;} int "
     "f(float a) {2;} int g(M::Byte<5>::P a) {3;} int g(int a) {4;} int h(Byte<1>::P a) {5;} int h(char* a) {6;}", {
        "?f@@YAHH@Z": 1, "?f@@YAHM@Z": 2, "?g@@YAHM@Z": 3, "?g@@YAHH@Z": 4, "?h@@YAHM@Z": 5, "?h@@YAHPAD@Z": 6,
        "f__Fi": 1, "f__Ff": 2, "g__Ff": 3, "g__Fi": 4, "h__Ff": 5, "h__FPc": 6,
    }),
    ("template<int A> struct Byte { typedef float P; }; namespace M { template<unsigned char A> struct Byte { "
     "typedef float P; }; } namespace L = M; template<> struct L::Byte<257> { typedef int P; }; int "
     "f(M::Byte<1>::P a) {1;} int f(float a) {2;}", {
        "?f@@YAHH@Z": 1, "?f@@YAHM@Z": 2, "f__Fi": 1, "f__Ff": 2,
    }),
    ("template<int A> struct Byte { typedef float P; }; namespace M { template<unsigned char A> struct Byte { "
     "typedef float P; }; } template<> struct ::M::Byte<257> { typedef int P; }; int f(M::Byte<1>::P a) {1;} int"
     " f(float a) {2;}", {
        "?f@@YAHH@Z": 1, "?f@@YAHM@Z": 2, "f__Fi": 1, "f__Ff": 2,
    }),
    ("template<int A> struct Byte { typedef float P; }; namespace K { namespace M { template<unsigned char A> "
     "struct Byte { typedef float P; }; } } namespace L = K::M; template<> struct L::Byte<257> { typedef int P; "
     "}; int f(K::M::Byte<1>::P a) {1;} int f(float a) {2;}", {
        "?f@@YAHH@Z": 1, "?f@@YAHM@Z": 2, "f__Fi": 1, "f__Ff": 2,
    }),
    ("template<int A> struct Byte { typedef float P; }; struct Outer { template<unsigned char A> struct Byte { "
     "typedef float P; }; }; typedef Outer O2; template<> struct O2::Byte<257> { typedef int P; }; int "
     "f(Outer::Byte<1>::P a) {1;} int f(float a) {2;}", {
        "f__Fi": 1, "f__Ff": 2,
    }),
    ("template<int A> struct Byte { typedef float P; }; template<class T> struct Outer { template<unsigned char "
     "A> struct Byte { typedef float P; }; }; template<> template<> struct Outer<int>::Byte<257> { typedef int "
     "P; }; int f(Outer<int>::Byte<1>::P a) {1;} int f(float a) {2;}", {
        "f__Fi": 1, "f__Ff": 2,
    }),
    ("template<unsigned char A> struct Byte { typedef float P; }; namespace M { template<int A> struct Byte { "
     "typedef float P; }; } template<> struct M::Byte<257> { typedef int P; }; int f(M::Byte<257>::P a) {1;} int"
     " f(float a) {2;} int g(M::Byte<1>::P a) {3;} int g(int a) {4;}", {
        "?f@@YAHH@Z": 1, "?f@@YAHM@Z": 2, "?g@@YAHM@Z": 3, "?g@@YAHH@Z": 4, "f__Fi": 1, "f__Ff": 2, "g__Ff": 3,
        "g__Fi": 4,
    }),
    ("enum { K = 3 }; namespace M { enum { K = 4 }; template<int A> struct Byte { typedef float P; }; } "
     "template<> struct M::Byte<K> { typedef int P; }; int f(M::Byte<3>::P a) {1;} int f(float a) {2;} int "
     "g(M::Byte<4>::P a) {3;} int g(int a) {4;}", {
        "?f@@YAHH@Z": 1, "?f@@YAHM@Z": 2, "?g@@YAHM@Z": 3, "?g@@YAHH@Z": 4, "f__Fi": 1, "f__Ff": 2, "g__Ff": 3,
        "g__Fi": 4,
    }),
    # CodeWarrior takes a mere `template<>` for an instance of a member, if no other member takes the same.
    ("template<class T> struct Box { T n; template<class U> int f(U a); int f(char* a); }; template<> int "
     "Box<int>::f(int a) {1;} template<> int Box<int>::f(char* a) {2;}", {
        "f<i>__6Box<i>Fi": 1, "f__6Box<i>FPc": 2,
    }),
    ("template<class T> struct Box { T n; template<class U> int f(U a); int f(char* a); }; template<class T> "
     "template<class U> int Box<T>::f(U a) {3;} template<> int Box<int>::f(int a) {1;} template<> int "
     "Box<int>::f(char* a) {2;} template int Box<char>::f<int>(int);", {
        "f<i>__6Box<i>Fi": 1, "f__6Box<i>FPc": 2, "f<i>__6Box<c>Fi": 3,
    }),
    ("template<class T> struct Box { T n; template<class U> int f(U a); int f(int a); }; template<> int "
     "Box<int>::f(int a) {1;}", {
        "?f@?$Box@H@@QAEHH@Z": 1, "f__6Box<i>Fi": 1,
    }),
    ("template<class T> struct Box { T n; template<class U> int f(U a); int f(T a); }; template<> int "
     "Box<int>::f(int a) {1;} template<> int Box<char>::f(int a) {2;} template<> int Box<char>::f(char a) {3;}", {
        "f__6Box<i>Fi": 1, "f<i>__6Box<c>Fi": 2, "f__6Box<c>Fc": 3,
    }),
    ("template<class T> struct Box { T n; template<class U> int f(U a); int f(int a) const; }; template<> int "
     "Box<int>::f(int a) {1;} template<> int Box<int>::f(int a) const {2;}", {
        "f<i>__6Box<i>Fi": 1, "f__6Box<i>CFi": 2,
    }),
    ("template<class T> struct Box { T n; template<class U> int operator+(U a); int operator+(char* a); }; "
     "template<> int Box<int>::operator+(int a) {1;} template<> int Box<int>::operator+(char* a) {2;}", {
        "__pl<i>__6Box<i>Fi": 1, "__pl__6Box<i>FPc": 2,
    }),
    ("template<class T> struct Box { T n; struct In { template<class U> int f(U a); int f(char* a); }; }; "
     "template<> int Box<int>::In::f(int a) {1;} template<> int Box<int>::In::f(char* a) {2;}", {
        "f<i>__Q26Box<i>2InFi": 1, "f__Q26Box<i>2InFPc": 2,
    }),
    ("namespace M { template<class T> struct Box; } namespace L = M; template<class T> struct L::Box { "
     "template<class U> int f(U a); }; template<> int M::Box<int>::f(int a) {1;}", {
        "f<i>__Q21M6Box<i>Fi": 1,
    }),
    ("template<class T> struct Box; template<> struct Box<char> { int f(int a); }; template<class T> struct Box "
     "{ T n; template<class U> int f(U a); int f(char* a); }; template<> int Box<int>::f(int a) {1;} template<> "
     "int Box<int>::f(char* a) {2;}", {
        "f<i>__6Box<i>Fi": 1, "f__6Box<i>FPc": 2,
    }),
    ("template<class T> struct Box { T n; int f(int a); int f(char* a); }; template<> struct Box<char> { "
     "template<class U> int f(U a); }; template<> int Box<int>::f(int a) {1;} template<> int Box<int>::f(char* "
     "a) {2;}", {
        "?f@?$Box@H@@QAEHH@Z": 1, "?f@?$Box@H@@QAEHPAD@Z": 2, "f__6Box<i>Fi": 1, "f__6Box<i>FPc": 2,
    }),
    # What is surely another function is none of these.
    ("template<class T> struct Box { int f(T (&a)[4]); }; template<class T> int Box<T>::f(T (&a)[4]) {1;}", {
        "?f@?$Box@H@@QAEHAAY04H@Z": 0, "f__7Box<Ci>FRA5_Ci": 0, "f__6Box<i>FRA4_A2_i": 0, "f__6Box<i>FRi": 0,
    }),
    ("template<class T> struct Box { int f(const T (&a)[4]); }; template<class T> int Box<T>::f(const T (&a)[4])"
     " {1;}", {"?f@?$Box@H@@QAEHAAY03H@Z": 0, "f__7Box<Vi>FRA4_Vi": 0, "f__7Box<Vi>FRA4_CVi": 1}),
    ("int f(X<const int>* a) {1;} int g(X<int* const>* a) {2;} int h(X<const Fn>* a) {3;} int k(X<const A4>* a) {4;}", {
        "?f@@YAHPAU?$X@H@@@Z": 0, "f__FP4X<i>": 0, "f__FP5X<Vi>": 0, "g__FP5X<Pi>": 0, "h__FP7X<Fc_i>": 0,
        "?k@@YAHPAU?$X@$$BY03H@@@Z": 0, "k__FP7X<A4_i>": 0,
    }),
    ("template<class T> struct Box { T n; int f(int a); template<class U> int g(U a); }; template<> int"
     " Box<int>::f(int a) {1;} template<> int Box<int>::g(int a) {2;}", {
        "f<i>__6Box<i>Fi": 0, "f__6Box<i>Fi": 1, "g__6Box<i>Fi": 0, "g<i>__6Box<i>Fi": 2,
    }),
    # Both may be meant: CodeWarrior takes the first here, and the second if that is called with a `<const int>`.
    ("template<class T> int f(T (&a)[4]) {1;} template<class T> int f(const T (&a)[4]) {2;}", {
        "f<Ci>__FRA4_Ci": 0, "f<i>__FRA4_Ci": 2, "f<i>__FRA4_i": 1,
    }),
)  # fmt: skip
# Said many times over, as in `overload_picks`, and with what is then looked up in it.
OF_MANY = (
    "namespace N { template<unsigned char A> struct B { typedef float P; }; } template<> struct N::B<#> { int n; };",
    "template<class T> struct Box# { Box#(int a); template<class U> int f(U a); int f(int a); int f(T a); };",
)
LOOKED_FOR = (
    ("template<class T> struct I { typedef float P; };", "template<class T> struct I<T[#]> { typedef int P; };",
     "int f(I<const int*>::P a)"),
    ("namespace N { template<int A> struct B { typedef float P; }; }", "template<> struct N::B<#> { typedef int P; };",
     "int f(N::B<9999>::P a)"),
    ("template<class T> struct Box { template<class U> int f(U a); };",
     "template<> struct Box<X<#> > { int f(int a); };", "template<> int Box<int>::f(int a)"),
)
