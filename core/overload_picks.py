"""Texts for `overload_plants` in which several functions have one name, and which of them each symbol
means. The symbols are those that MSVC 6.5 and CodeWarrior GC 2.6 gave, but no compiler is asked.
"""
from __future__ import annotations

TYPES = (
    "typedef struct { int n; } An; typedef struct tagT { int n; } T, *PT; enum E { Z };"
    " typedef unsigned long DWORD; typedef const char* LPCSTR; typedef int (*CB)(int, An*);"
    " typedef DWORD HANDLE; typedef int BOOL; struct S { int n; };\n"
    " struct UA { struct D { int f(); }; }; struct UB { struct D { int f(); }; }; namespace N { struct S {}; }"
    " template<class T> struct X {}; typedef X<PT> XP; typedef int Fn(int); typedef int A4[4];"
    " template<class T, class U> struct Y {};\n"
)
# Functions, each with its number for a body, and which of them each symbol is; 0 for none.
PICKS: tuple[tuple[str, dict[str, int]], ...] = (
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
    # Neither type is declared, so it can't be told. A public function is no `inline` one, but which
    # one another declaration means is not known either.
    ("int f(Lost a) {1;} int f(Gone a) {2;}", {"?f@@YAHH@Z": 0}),
    ("constexpr int f(Lost a) {1;} int f(Gone a) {2;}", {"?f@@YAHH@Z": 2}),
    ("constexpr int f(Lost a); int f(Lost a) {1;} int f(Gone a) {2;}", {"?f@@YAHH@Z": 0}),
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
    # Only a declaration in the scope of a function says that it is one of C.
    ('namespace N { extern "C" int f(int a); } namespace L = N; int L::f(int a) {1;} int f(int a) {2;}', {
        "_f": 1, "f": 1,
    }),
    ('extern "C" int f(int a); namespace M { namespace N { extern "C" int f(int a); } }'
     " namespace N { int f(int a) {1;} } int f(int a) {2;}", {"_f": 2, "f": 2}),
    # Names that lead to themselves, or to more scopes than can be counted, may be any.
    ("namespace A = B; namespace B = A; int A::f(int a) {1;} int S::f(int a) {2;}", {
        "?f@S@@QAEHH@Z": 2, "?f@Gone@@QAEHH@Z": 1,
    }),
    ("".join(f"typedef W{n + 1}::W{n + 1} W{n}; namespace W{n} = W{n + 1}::W{n + 1}; " for n in range(40))
     + "int W0::f(int a) {1;} int S::f(int a) {2;}", {"?f@S@@QAEHH@Z": 2, "?f@Gone@@QAEHH@Z": 1}),
    ("namespace R { typedef int f; } R::f (UA::D::f(int a)) {1;} R::f ((UB::D::f))(int a) {2;}"
     " Y<int, sizeof(f(0))> (*S::f(int a))(int) {3;} int S::k(int a[sizeof(f(0))]) {4;}", {
        "?f@D@UA@@QAEHH@Z": 1, "f__Q22UB1DFi": 2, "?f@R@@YAHH@Z": 0, "?k@S@@QAEHQAH@Z": 4,
    }),
    ("int A::template B<int>::f(int a) {1;} int UA::B<int>::f(int a) {2;}", {
        "?f@?$B@H@A@@QAEHH@Z": 1, "f__Q22UA4B<i>Fi": 2,
    }),
    # A constructor that takes a function, or an `f` that gives an `S`: so it is not told from the other.
    ("S::S(f(int a)) {1;} int f(Lost a) {2;}", {"?f@@YAHH@Z": 0, "??0S@@QAE@P6AHH@Z@Z": 1}),
    ("S::S(f(int a)) {1;} int f(float a) {2;}", {"?f@@YAHM@Z": 2}),
    ("namespace R { typedef int R; } namespace N { struct R { R(int (*a)(int)); }; }"
     " R::R (f(int a)) {1;} int f(Lost a) {2;} N::R::R (f(int a)) {3;}", {"?f@@YAHH@Z": 1}),
    # A `static` keeps only a function from the other files that is of no class, and one alone.
    ("struct V { static int f(Lost a); }; int V::f(Lost a) {1;} int V::f(Gone a) {2;}", {"?f@V@@SAHH@Z": 0}),
    ("static int S::m(Lost a) {1;} int S::m(Gone a) {2;}", {"?m@S@@QAEHH@Z": 0}),
    ("static int f(Lost a) {1;} int f(Gone a) {2;}", {"?f@@YAHH@Z": 2}),
    ("static int f(Lost a); int f(Lost a) {1;} int f(Gone a) {2;}", {"?f@@YAHH@Z": 0}),
    # From ahead of the inner `Num` the outer is meant. From an unknown place it may be either.
    ("typedef int Num; namespace M { typedef Num P; typedef float Num; int f(P a) {1;} int f(char* a) {2;} }", {
        "?f@M@@YAHH@Z": 1, "?f@M@@YAHM@Z": 0,
    }),
    ("typedef int Num; namespace M { typedef float Num; int f(Num a) {1;} int f(Lost a) {2;} }", {"?f@M@@YAHH@Z": 0}),
    # What an instance has for the parameters of its template.
    ("template<class T, class U> struct P2 { typedef U B; typedef const T* A; }; template<class T> struct I"
     " { typedef typename P2<char, T>::B R; typedef Y<T, X<T> > S; }; int f(I<int>::R a) {1;}"
     " int f(P2<float, int>::A a) {2;} int f(I<char>::S* a) {3;} int f(P2<int>::B* a) {4;}", {
        "?f@@YAHH@Z": 1, "?f@@YAHPBM@Z": 2, "?f@@YAHPAU?$Y@DU?$X@D@@@@@Z": 3, "?f@@YAHPAM@Z": 4,
    }),
    ("template<class T> struct I { typedef int P; }; template<> struct I<char> final { typedef float Q; };"
     " int f(I<char>::P a) {1;} int f(I<int>::P a, int b) {2;} int f(Lost a) {3;}", {"?f@@YAHH@Z": 0, "?f@@YAHHH@Z": 2}),
    # Of a number that is no `int`, or in a list behind another, it is not told what it stands for.
    ("template<int N> struct I { typedef Y<int[N], X<int> > R; }; template<bool N> struct J { typedef"
     " Y<int[N], X<int> > R; }; int f(I<3>::R* a) {1;} int f(J<3>::R* a, int b) {2;}"
     " int f(J<3>::R* a, char b) {3;}", {
        "?f@@YAHPAU?$Y@$$BY02HU?$X@H@@@@@Z": 1, "?f@@YAHPAU?$Y@$$BY00HU?$X@H@@@@H@Z": 2,
        "?f@@YAHPAU?$Y@$$BY00HU?$X@H@@@@D@Z": 3,
    }),
    # A member of the class, or a base of the same name, does not lead to itself.
    ("struct B { typedef int P; }; struct C : B { typedef B Q; typedef P B; }; int f(C::P a) {1;}"
     " int f(C::Q* a) {2;} int f(float a) {3;}", {"?f@@YAHH@Z": 1, "?f@@YAHPAUB@@@Z": 2, "?f@@YAHM@Z": 3}),
    ("template<class T> struct I : I<T*>::Q {}; template<class T> struct J { typedef typename J<Y<T, T> >::P P;"
     " }; int f(I<int>::P a) {1;} int f(J<int>::P a, int b) {2;}", {"?f@@YAHH@Z": 1, "?f@@YAHHH@Z": 2}),
    # Within a template compilers differ in whether a base that depends on it says what a name is.
    ("typedef float P; struct B { typedef int P; }; template<class T> struct I : T { typedef P Q; };"
     " int f(I<B>::Q a) {1;} int f(Lost a) {2;}", {"?f@@YAHH@Z": 0, "?f@@YAHM@Z": 0}),
    # A number may be shifted twice, or to where it is no `int`.
    ("template<int N> struct I {}; int f(I<(1 << 2)>* a) {1;} int f(I<64 >> 1 >> 1>* a) {2;}"
     " int f(I<1 << 31>* a) {3;} int f(I<0xffffffff>* a, int b) {4;}", {
        "?f@@YAHPAU?$I@$03@@@Z": 1, "?f@@YAHPAU?$I@$0BA@@@@Z": 2, "?f@@YAHPAU?$I@$0?IAAAAAAA@@@@Z": 3,
        "?f@@YAHPAU?$I@$0?0@@H@Z": 4,
    }),
    # A name for a template is open, in no scope at all and in a class whose base has another of it.
    ("template<class T> using Id = T; int f(Id<int> a) {1;} int f(char* a) {2;}", {"?f@@YAHH@Z": 1, "?f@@YAHPAD@Z": 2}),
    ("struct B { struct Id {}; }; template<class T> struct I : B { template<class U> using Id = U; };"
     " int f(I<char>::Id<int> a) {1;} int f(char* a) {2;}", {"?f@@YAHH@Z": 1, "?f@@YAHPAD@Z": 2}),
    # A `struct V` where the only `V` is a type that can't be read.
    ("template<int N> struct I {}; using V = I<1 < 2>; struct C { struct V* p; }; int f(V* a) {1;}"
     " int f(char* a) {2;}", {"?f@@YAHPAD@Z": 2, "?f@@YAHPAUV@@@Z": 1}),
    # What an instance says itself may be a class in one and none in another.
    ("template<class T> struct I { struct P {}; }; template<> struct I<char> { typedef int P; };"
     " int f(I<char>::P* a) {1;} int f(char* a) {2;}", {"?f@@YAHPAH@Z": 1, "?f@@YAHPAUP@?$I@H@@@Z": 1}),
    # `struct V` is one that is seen from there, and else one of the namespace around, not of the class.
    ("struct V; namespace M { int g(struct V* a); int f(V* a) {1;} int f(char* a) {2;} }", {
        "?f@M@@YAHPAUV@@@Z": 1, "?f@M@@YAHPAUV@1@@Z": 1, "?f@M@@YAHPAD@Z": 2,
    }),
    ("namespace M { struct C { friend struct V; int g(struct W* a); }; int f(V* a) {1;} int f(W* a) {2;} }", {"?f@M@@YAHPAUV@1@@Z": 1, "?f@M@@YAHPAUW@1@@Z": 2}),
    # An enumerator hides a type only where a number may stand, and a parameter only takes one of both.
    ("template<class T, int N> struct I {}; struct K {}; namespace M { enum { K = 4 }; int f(I<K, K>* a) {1;}"
     " int f(I<int, K>* a) {2;} int f(char* a) {3;} }", {
        "?f@M@@YAHPAU?$I@UK@@$03@@@Z": 1, "?f@M@@YAHPAU?$I@H$03@@@Z": 2, "?f@M@@YAHPAD@Z": 3,
    }),
    # The kind of each parameter is told though one is a template, and a `>>` may close two of them.
    ("template<template<class> class C, int N> struct I {}; struct K {}; namespace M { enum { K = 4 };"
     " int f(I<X, K>* a) {1;} int f(I<X, 5>* a) {2;} int f(char* a) {3;} }", {
        "?f@M@@YAHPAU?$I@UX@@$03@@@Z": 1, "?f@M@@YAHPAD@Z": 3,
    }),
    ("int f(X<X<int>> a, Y<X<int>, int>* b) {1;} int f(X<X<int>> a, int b) {2;} X<X<int>> f(int a) {3;}", {
        "?f@@YAHU?$X@U?$X@H@@@@PAU?$Y@U?$X@H@@H@@@Z": 1, "?f@@YAHU?$X@U?$X@H@@@@H@Z": 2, "?f@@YAHH@Z": 3,
    }),
    # What a number is stays, if its type is wide enough.
    ("template<bool B> struct I {}; template<unsigned N> struct J {}; int f(I<0>* a) {1;} int f(I<1>* a) {2;}"
     " int f(J<300>* a) {3;} int f(J<301>* a) {4;}", {
        "?f@@YAHPAU?$I@$0A@@@@Z": 1, "?f@@YAHPAU?$I@$00@@@Z": 2, "f__FP6J<300>": 3, "f__FP6J<301>": 4,
    }),
    # A name for a `struct V*` declares the class as well.
    ("namespace M { using V2 = struct V*; int f(V* a) {1;} int f(char* a) {2;} } typedef float V;", {
        "?f@M@@YAHPAUV@1@@Z": 1, "?f@M@@YAHPAD@Z": 2,
    }),
    # A `using` names a template too, and a type of another scope.
    ("namespace N { template<class T> struct Q {}; typedef int R; } namespace M { using N::Q; using N::R;"
     " int f(Q<int>* a) {1;} int f(R* a) {2;} int f(Lost a) {3;} }", {
        "?f@M@@YAHPAU?$Q@H@N@@@Z": 1, "?f@M@@YAHPAH@Z": 2,
    }),
    # What a friend takes is looked up in the class that it is defined in.
    ("typedef float P; struct W { typedef int P; friend int f(P a) {1;} }; int f(float a) {2;}", {
        "?f@@YAHH@Z": 1, "?f@@YAHM@Z": 2,
    }),
    ("typedef float T; template<class T> struct W { friend int f(T a) {1;} }; int f(float a) {2;}", {"?f@@YAHH@Z": 1}),
    # One whose name can't be read may be the function: then it is not told, unless another surely is.
    ("template<int N> struct I {}; int I<1<2>::f(int a) {1;} int S::f(Lost a) {2;}", {"?f@S@@QAEHH@Z": 0}),
    ("template<int N> struct I {}; int I<1<2>::f(int a) {1;} int S::f(int a) {2;}", {
        "?f@S@@QAEHH@Z": 2, "?f@?$I@$00@@QAEHH@Z": 0,
    }),
    ("int ::template f<int>(int a) {1;} int S::template f<int>(int a) {2;}", {"f<i>__Fi": 1, "f<i>__1SFi": 2}),
)  # fmt: skip
# Of MSVC 6.5, but for the last: only a later one names a function type with a `const` behind it.
READ = {
    "?f@@YAHAAY03$$CBH@Z": ("f",), "?f@@YAHPAU?$X@$$CDH@@@Z": ("f",), "?f@@YAHPAY112$$CBUS@@@Z": ("f",),
    "?f@@YAHPAU?$Box@$$BY03H@@@Z": ("f",), "?f@?$X@$$BY03$$CBH@@QAEHH@Z": ("X", "f"),
    "?f@?$X@$$CBH@@QAEHH@Z": ("X", "f"), "?f@?$X@PQS@@H@@QAEHH@Z": ("X", "f"),
    "?f@?$X@P8S@@AEHH@Z@@QAEHH@Z": ("X", "f"), "?f@?$X@$$A6AHH@Z@@QAEHH@Z": ("X", "f"),
    "?f@?$X@$$A8@@BAHH@Z@@QAEHH@Z": ("X", "f"),
}  # fmt: skip
# Heads that have a `>>`, or a `<` that compares, and how they are read. Of one of a template this is what
# stands in its list, and else all of it.
HEADS = {
    "Wrap<X<1 < 8 >> K && K < 2> >::P T": "Wrap < X < 1 < 8 >> K & & K < 2 > > :: P T",
    "Deep<Wrap<X<K < 8 >> J && J < 2> > >::P T": "Deep < Wrap < X < K < 8 >> J & & J < 2 > > > :: P T",
    "Wrap<Wrap<X<8 >> K < 3, K < 2> > >::P T": "Wrap < Wrap < X < 8 >> K < 3 , K < 2 > > > :: P T",
    "struct Outer<Wrap<X<K < 8 >> J, M < 2> > >": "struct Outer < Wrap < X < K < 8 >> J , M < 2 > > >",
    "template<class T = Wrap<X<8 >> K < 3 && 1 < 2> >, class U = int> struct Y":
        "class T = Wrap < X < 8 >> K < 3 & & 1 < 2 > > , class U = int",
    "template<class T = Deep<Wrap<X<K < 8 >> J && J < 2> > >, class U = int> struct Y":
        "class T = Deep < Wrap < X < K < 8 >> J & & J < 2 > > > , class U = int",
    "template<int A = 1 < 2, class U = Box<int> S<3>::*, class W = int> struct X":
        "int A = 1 < 2 , class U = Box < int > S < 3 > :: * , class W = int",
    "template<int A = 1 < 2, class U = X<Box<int> S::*>, class W = int> struct X":
        "int A = 1 < 2 , class U = X < Box < int > S :: * > , class W = int",
    "template<int A = 1 < 2, Box<int> S::* P = 0, class W = int> struct X":
        "int A = 1 < 2 , Box < int > S :: * P = 0 , class W = int",
    "template<int A = 1 < 2, Box<int> P = 0, class W = int> struct X":
        "int A = 1 < 2 , Box < int > P = 0 , class W = int",
    "template<int A = 1 < 2, class T> bool operator>(X<T> a, int b)": "int A = 1 < 2 , class T",
}
# The names of classes and enumerations that a text has.
TAGGED = {
    "using P = struct A*; template<class T> using Q = struct B*;": {"A", "B"},
    "enum { K = sizeof(struct A*) }; void* g[] = { (struct B*)0 }; int f() throw(struct C*);": {"A", "B", "C"},
    "template<class T = struct A*, template<class U> class V = X, int N = 1 < 2> struct Y;": {"A", "Y"},
    "enum class Color { A }; enum struct Tint { B }; enum Old { C };": {"Color", "Tint", "Old"},
    "template<template<class> class T, template<class> class U = V> struct X { T<int> t; };": {"X"},
    "template<class T> class Y; template<class T> struct Z : Y<T> {};": {"Y", "Z"},
    "template<> struct X<K < 2> {}; template<> struct N::Y<1 < 2 && 3 < 4>; struct Z<(K) < 2> {};": {"X", "Z"},
    "struct A; int f(struct A* a, class B b, struct N::C* c); template<class T> int g(union D* d);": {"A", "B", "D"},
}
# What a header may say many times over, with another number for each `#`.
REPEATED = (
    "struct TagA; struct TagB { int x; float y; }; typedef struct TagB AliasB; namespace NS {"
    " enum { E1 = 1, E2 = 2 }; int proto(struct Fwd* p, int a, const AliasB* b); }",
    "struct V; int p#(struct V* a);",
    "namespace N# { int a#; } using namespace N#; int p#(struct T#* a);",
    "struct B { int n; }; struct D : B { struct T#* a; };", "using V = X<1 < 2>; int p#(struct V* a);",
    "typedef struct tagV V; typedef V* PV; int p(struct V* a);",
    "namespace N { struct V; } using N::V; int p#(struct V* a);",
)
# Heads ahead of a `{`, and whether they may be that of a function whose name can't be told.
NAMELESS = {
    "struct __declspec(align(16))": False, "typedef struct __declspec(align(16)) __declspec(novtable)": False,
    "enum __declspec(uuid(\"\"))": False, "struct S __declspec(align(16))": True, "struct S alignas(int x)": True,
    "int typeof(int x)": True,
}
