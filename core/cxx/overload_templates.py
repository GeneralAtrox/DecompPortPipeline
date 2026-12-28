"""Units and texts for `overload_plants` that have to do with templates: a target that is an instance of
one, and what the parameters of one hide and where. The rival is an `inline` overload.
"""
from __future__ import annotations

from core.cxx.overload_cases import OPEN, Unit

_ID = "template<class T> struct Id { typedef T Q; };\ntemplate<> struct Id<char> { typedef int Q; };\n"
_BASE = "struct Base { typedef int P; enum { K = 4 }; template<int A, int B> struct h { enum { V = 4 }; }; };\n"
_BOX = "template<int N> struct Box { int n; };\n"
_X_OF_TWO = "template<class {0}> struct R{1} {{ inline int f(float x); int f(int a); }};\n"
_RIVAL, _SPECIAL = "int f(Id<float>::Q x) { return (int)x$; }\n", "int R<float>::f(Id<float>::Q x) { return (int)x$; }\n"
_OWN = "{{ return f(1.5f) + q({})$; }}\n"
_R_OF_FLOAT, _R_OF_5 = ("?f@?$R@M@@QAEHH@Z", "f__4R<f>Fi"), "template<> int R<5>::f("


def _of_pair(between: str, declared: str) -> Unit:
    """A target that compares with an `h` of its namespace, a pointer to a member of a `Pair` of two."""
    return Unit(
        "inline int M::f(Id<float>::Q x) { return (int)x$; }\n",
        f"int M::f(Outer<sizeof h < 8 >> b, sizeof W<2>(0), 5>* a) {_OWN.format('a->n')}",
        ("?f@M@@YAHPAU?$Outer@$0A@$03$04@@@Z", "f__1MFP12Outer<0,4,5>"),
        f"{OPEN}enum {{ b = 1 }};\nstruct S {{ int m; }};\ntemplate<class A, class B> struct Pair {{ int m; }};\n"
        "template<int A, int B> inline int h(int x) { return x + A + B; }\n"
        "template<int N> inline int W(int x) { return x + N; }\ninline int W(float x) { return (int)x; }\n"
        f"template<int A, int B, int C = 9> struct Outer {{ int n; }};\n{between}"
        f"namespace M {{ {declared} inline int f(float x); int f(Outer<0, 4, 5>* a); }}\n",
    )


TEMPLATED = {
    # The parameters of a class template are seen in its braces, and there a base hides them.
    "a member of an instance for itself, of a type of its base": Unit(
        f"template<> inline {_SPECIAL}", f"template<> int R<float>::f(P a) {_OWN.format('a')}", _R_OF_FLOAT,
        f"{OPEN}{_BASE}{_X_OF_TWO.format('P', ' : Base')}",
    ),
    "a member of an instance for itself, of a list with a template of its base": Unit(
        "template<> inline int R<5>::f(Id<float>::Q x) { return (int)x$; }\n",
        f"{_R_OF_5}Outer<h<8 >> b, Z < Var<int>::W < 2>::V>* a) {_OWN.format('a->n')}",
        ("?f@?$R@$04@@QAEHPAU?$Outer@$03$08@@@Z", "f__4R<5>FP10Outer<4,9>"),
        f"{OPEN}{_BASE}enum {{ b = 1, Z = 3 }};\ntemplate<class T> struct Var {{ enum {{ W = 5 }}; }};\n"
        "template<> struct Var<char> { int m; };\ntemplate<int A, int B = 9> struct Outer { int n; };\n"
        "template<int h> struct R : Base { inline int f(float x); int f(Outer<4>* a); };\n",
    ),
    "a member of an instance for itself, of a number of its base": Unit(
        "template<> inline int R<5>::f(Id<float>::Q x) { return (int)x$; }\n",
        f"{_R_OF_5}Box<K>* a) {_OWN.format('a->n')}", ("?f@?$R@$04@@QAEHPAU?$Box@$03@@@Z", "f__4R<5>FP6Box<4>"),
        f"{OPEN}{_BASE}{_BOX}template<int K> struct R : Base {{ inline int f(float x); int f(Box<4>* a); }};\n",
    ),
    "one of a type that a base has and not the parameter of its name": Unit(
        f"inline {_RIVAL}", f"int f(R<float>::Q a) {_OWN.format('a')}", lean=f"{OPEN}{_BASE}"
        "template<class P> struct R : Base { typedef P Q; };\ninline int f(float x);\nint f(int a);\n",
    ),
    # A comma in the arguments of a template parts no declarators.
    "one beside a pointer to a member of an instance for two types": _of_pair("", "extern int Pair<int, S>::*h;"),
    "one beside two pointers to members of an instance for two types": _of_pair(
        "", "extern int Pair<int, S>::*g, Pair<int, S>::*h;"
    ),
    # The target is what a template gives.
    "an instance of a function that is a template": Unit(
        f"inline {_RIVAL}", f"template<class T> int f(T a) {_OWN.format('a')}template int f<int>(int a);\n",
        ("?f@@YAHH@Z", "f<i>__Fi"), f"{_ID}inline int f(float x);\ntemplate<class T> int f(T a);\n",
    ),
    "a member of an instance, which its template defines": Unit(
        "template<> inline int Box<int>::f(Id<float>::Q x) { return (int)x$; }\n",
        f"template<class T> int Box<T>::f(int a) {_OWN.format('a')}"
        "typedef int (Box<int>::*Pf)(int);\nPf use_f() { return &Box<int>::f; }\n",
        ("?f@?$Box@H@@QAEHH@Z", "f__6Box<i>Fi"),
        f"{_ID}template<class T> struct Box {{ T n; inline int f(float x); int f(int a); }};\n",
    ),
    "an instance of a member that is a template": Unit(
        "inline int S::f(Id<float>::Q x) { return (int)x$; }\n",
        f"template<class U> int S::f(U a) {_OWN.format('(int)a')}template int S::f<int>(int a);\n", ("", "f<i>__1SFi"),
        f"{OPEN}struct S {{ int n; inline int f(float x); template<class U> int f(U a); }};\n",
    ),
}  # fmt: skip
_X = "template<class T> int X<T>::f(int a) {1;} "
_OF_6 = "enum { N1 = 2, N2 }; template<class A, class B> struct Two { enum { V = 5 }; }; template<int N> struct I {}; "
_TOLD = (
    " template<class T> struct J { typedef T P; }; template<> struct J<char> { typedef int P; };"
    " int g(J<float>::P a) {8;} int g(char* a) {9;}"
)
# As in `overload_picks`.
OF_TEMPLATES: tuple[tuple[str, dict[str, int]], ...] = (
    # Behind the braces of its class MSVC 6.5 still has the parameter, and CodeWarrior what is around, but what
    # a base has hides both.
    ("typedef int P; struct B2 { typedef int P; }; template<class P> struct R { int f(P a); }; template<class P>"
     " struct RB : B2 { int f(P a); }; template<> int R<float>::f(P a) {1;} template<> int RB<float>::f(P a) {2;}", {
        "?f@?$R@M@@QAEHM@Z": 1, "f__4R<f>Fi": 1, "?f@?$RB@M@@QAEHH@Z": 2, "f__5RB<f>Fi": 2, "?f@?$RB@M@@QAEHM@Z": 0,
    }),
    # One that is written for some arguments is that of these, and no template then.
    ("template<class T> int h(T a) {1;} template<> int h<int>(int a) {2;} int h(char* a) {3;}", {
        "?h@@YAHH@Z": 2, "h<i>__Fi": 2, "h<f>__Ff": 1, "?h@@YAHPAD@Z": 3, "h__FPc": 3,
    }),
    ("template<class T> int h(int a) {1;} template<> int h<char>(int a) {2;} int h(float a) {3;}", {
        "h<c>__Fi": 2, "h<f>__Fi": 1, "?h@@YAHM@Z": 3,
    }),
    (f"{_X}template<> int X<char>::f(int a) {{2;}}", {
        "?f@?$X@D@@QAEHH@Z": 2, "f__4X<c>Fi": 2, "f__4X<i>Fi": 1,
    }),
    (f"{_X}typedef X<int> XI; template<> int XI::f(int a) {{2;}}", {"f__4X<i>Fi": 2, "f__4X<c>Fi": 1}),
    # A function beside a template: CodeWarrior says which it is, and MSVC has more than one copy of an instance.
    ("template<class T> int f(T a) {1;} int f(Lost a) {2;}", {"f__Fi": 2, "f<i>__Fi": 1, "?f@@YAHH@Z": 2}),
    ('template<class T> int f(T a) {1;} extern "C" int f(int a) {2;}', {"_f": 2, "f": 2, "f<i>__Fi": 1}),
    ("struct S2 { template<class U> int g(U a); int g(Lost a); }; template<class U> int S2::g(U a) {1;}"
     " int S2::g(Lost a) {2;}", {"g<i>__2S2Fi": 1, "g__2S2Fi": 2}),
    ("template<class T> struct W2 { int g(int a); }; template<> struct W2<int> { template<class U> int g(U a);"
     " int g(Lost a); }; template<class U> int W2<int>::g(U a) {1;} int W2<int>::g(Lost a) {2;}", {
        "g<i>__5W2<i>Fi": 1, "g__5W2<i>Fi": 2,
    }),
    # An `inline` one of a template says nothing of what is written for some arguments.
    ("template<class T> inline int f(int a); template<> int f<int>(int a) {1;} int f(Lost a) {2;}"
     " template<class T> int f(int a, T b) {3;}", {"f<i>__Fi": 1, "f<i>__Fii": 3}),
    # An instance is as its template says, if the text has another only for what surely are others.
    ("template<class T> struct I { typedef T P; }; template<> struct I<char> { typedef int P; }; int f(I<float>::P a)"
     " {1;} int f(I<char>::P a, int b) {2;} int f(I<int*>::P a) {3;} int f(char* a, int b) {4;}", {
        "?f@@YAHM@Z": 1, "?f@@YAHPAH@Z": 3, "?f@@YAHHH@Z": 2, "?f@@YAHH@Z": 0,
    }),
    ("template<class T> struct I { typedef T P; }; typedef I<Lost>::P L; template<> struct I<L> { typedef int P; };"
     " int f(I<float>::P a) {1;} int f(Gone a) {2;}" + _TOLD, {"?f@@YAHM@Z": 0, "?f@@YAHH@Z": 0, "?g@@YAHH@Z": 0}),
    ("template<class T> struct I; template<> struct I<char> { typedef int P; }; template<class T> struct I"
     " { typedef int P; }; int f(I<float>::P a) {1;} int f(Gone a) {2;}" + _TOLD, {"?f@@YAHH@Z": 0, "?g@@YAHH@Z": 0}),
    # Where a base depends on a parameter, MSVC 6.5 has a name from there, and CodeWarrior the parameter.
    ("template<class T> struct Q2 { typedef int P; }; template<class P> struct R : Q2<P> { typedef P Z; };"
     " int f(R<float>::Z a) {1;} int f(char* a) {2;} struct B {}; template<class T> struct R1 : T { typedef T Z; };"
     " int g(R1<B>::Z* a) {3;} int g(Lost a) {4;}", {
        "?f@@YAHH@Z": 1, "f__Ff": 1, "f__FPc": 2, "?g@@YAHPAUB@@@Z": 3,
    }),
    # What an enumerator is counts from the one ahead, whatever has a comma in its value.
    (f"{_OF_6}enum {{ E1 = Two<int, S>::V, E2 }}; int f(I<E2>* a) {{1;}} int f(I<N2>* a) {{2;}} int f(Lost a) {{3;}}", {
        "?f@@YAHPAU?$I@$05@@@Z": 1, "f__FP4I<3>": 2, "?f@@YAHPAU?$I@$06@@@Z": 3,
    }),
)  # fmt: skip
AROUND = (
    "enum { b = 1, K = 4 }; typedef float T; template<int N> struct Box {}; template<class U> struct Var { enum"
    " { K = 1 }; }; template<int A, int C, class U = char> struct Outer {}; struct S { template<int A, int B>"
    " static int h(int x); }; "
)
_LIST = "Outer<sizeof S::h<8 >> b, Var<int>::K < 2>(0)>"
# Heads whose own parameters hide what is around, with what may not be told of them then, and beside each one that
# has none of that name, with what it is.
HIDING = (
    (f"template<class S> int f({_LIST}* a)", "('Outer', (('N', None),", "int f(int S, T* a)", "float"),
    (f"template<class S> struct R<{_LIST} > {{", "('Outer', (('N', None),", "template<T> int f(T* a)", "float"),
    ("template<int K> struct R<Box<K> > {", "('N', 4)", "int f(int K, Box<K>* a)", "('N', 4)"),
    ("template<class U, U K> int f(Box<K>* a)", "('N', 4)", "template<class U, U> int f(Box<K>* a)", "('N', 4)"),
    ("template<class T> int f(T* a)", "float", "template<template<class T> class C> int f(T* a)", "float"),
)
