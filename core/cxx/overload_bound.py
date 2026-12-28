"""Units and texts for `overload_plants` in which only the arguments that a symbol has for the parameters of each
template tell two overloads apart, or a qualifier: that of a function, of a reference or behind the parameters. Then
members that one statement declares, and headers with as many specializations as questions about them.
"""
from __future__ import annotations

from core.cxx.overload_cases import OPEN, Unit

_BODY = "{{ return (int)x{}$; }}\n"
_X = "template<class T> struct X { int n; };\ntypedef int& IntRef;\ntypedef int Fn(int);\n"
_J = "template<class T> struct J { typedef X<const T> P; };\n"
_ARRAYS = ("?f@@YAHAAY03$$CBH@Z", "")


def _of_pair(own: str, used: str, rival: str, *symbols: str) -> Unit:
    """A member of an instance whose first argument has a `const` that says nothing of its second one."""
    ahead = "template<class U, class T> {}int PairBox<U, T>::f({}) "
    return Unit(
        ahead.format("inline ", rival) + _BODY.format("[0]"),
        ahead.format("", own) + f"{{ return q({used})$; }}\ntemplate struct PairBox<const char, int>;\n", symbols,
        f"template<class U, class T> struct PairBox {{ int n; int f({own}); inline int f({rival}); }};\n",
    )


def _of_box(rival: str, own: str, given: str, *symbols: str, lean: str = "", cv: tuple[str, str] = ("", "")) -> Unit:
    """A member that a template gives, beside one that is written out and is another for what it takes, or for the
    qualifiers behind that. What the first takes can't be told, nor does the object say that others may see it."""
    of_rival, of_own = cv
    return Unit(
        f"template<> inline int Box<int>::f({rival}) {of_rival}{{ return (int)x$; }}\n",
        f"template<class T> int Box<T>::f({own}) {of_own}{{ return q((int)a)$; }}\n"
        f"typedef int (Box<int>::*Pf)({given}) {of_own};\nPf use_f() {{ return &Box<int>::f; }}\n", symbols,
        f"{OPEN}{_X}{lean}template<class T> struct Box {{ int n; int f({own}) {of_own}; "
        f"inline int f({rival}) {of_rival}; }};\n",
    )


def _of_two(rival: str, own: str, symbol: str, lean: str = "") -> Unit:
    """Two that other files can see, which only CodeWarrior takes for others."""
    return Unit(
        f"int f({rival}) {_BODY.format('')}", f"int f({own}) {{ return q((int)a)$; }}\n", ("", symbol),
        f"{_X}{lean}int f({rival});\nint f({own});\n",
    )


def _of_member(members: str, *symbols: str) -> Unit:
    """A member beside a template of its name. That it is one itself is said behind another in a statement, or by
    the name of a type."""
    return Unit(
        "template<> inline int Box<int>::f(Id<float>::Q x) { return (int)x$; }\n",
        "template<> int Box<int>::f(int a) { return q(a)$; }\n", symbols, f"{OPEN}typedef int Fn(int);\n"
        f"template<class T> struct Box {{ T n; inline int f(float x); template<class U> int f(U a); {members} }};\n",
    )


def _of_this(rival: str, own: str, *symbols: str) -> Unit:
    return _of_box("int x", "Id<int>::Q a", "int", *symbols, cv=(rival, own))


_MEMBER = ("?f@?$Box@H@@QAEHH@Z", "f__6Box<i>Fi")
BOUND = {
    # MSVC 6.5 does not say for which arguments a function is there, and either may be meant: nothing passes.
    "one of two templates for an array, by its address": Unit(
        "template<class T> inline int f(const T (&x)[4]) { return x[0]$; }\n",
        "template<class T> int f(T (&a)[4]) { return q(a[0])$; }\ntypedef int (*Pf)(const int (&)[4]);\n"
        "Pf use_f() { return &f; }\n", _ARRAYS, "template<class T> int f(T (&a)[4]);\n", "",
    ),
    "one of two templates for an array, written out": Unit(
        "template<class T> inline int f(T (&x)[4]) { return x[0]$; }\n",
        "template<class T> int f(const T (&a)[4]) { return q(a[0])$; }\ntemplate int f(const int (&a)[4]);\n",
        _ARRAYS, "", "",
    ),
    "a member of an instance for two types, of a `const` array": _of_pair(
        "const T (&a)[4]", "a[0]", "T (&x)[4]", "?f@?$PairBox@$$CBDH@@QAEHAAY03$$CBH@Z", "f__13PairBox<Cc,i>FRA4_Ci"
    ),
    "a member of an instance for two types, of an array": _of_pair(
        "T (&a)[4]", "a[0]", "const T (&x)[4]", "?f@?$PairBox@$$CBDH@@QAEHAAY03H@Z", "f__13PairBox<Cc,i>FRA4_i"
    ),
    "a member of an instance, of a `const` array that is a pointer": _of_pair(
        "const T a[4]", "a[0]", "T x[4]", "?f@?$PairBox@$$CBDH@@QAEHQBH@Z", "f__13PairBox<Cc,i>FPCi"
    ),
    "a member of an instance, of an array that is a pointer": _of_pair(
        "T a[4]", "a[0]", "const T x[4]", "?f@?$PairBox@$$CBDH@@QAEHQAH@Z", "f__13PairBox<Cc,i>FPi"
    ),
    "a member of an instance, of a reference to a `const`": _of_pair(
        "const T& a, int b", "a + b", "T& x, int b", "?f@?$PairBox@$$CBDH@@QAEHABHH@Z", "f__13PairBox<Cc,i>FRCii"
    )._replace(sibling="template<class U, class T> inline int PairBox<U, T>::f(T& x, int b) { return x + b$; }\n"),
    # What a `const` says of a function or a reference is another type for CodeWarrior.
    "a member of an instance beside one that takes a `const` function": _of_box(
        "const Fn x", "Id<Fn*>::Q a", "Fn*", "", "f__6Box<i>FPFi_i"
    ),
    "a member of an instance beside one that takes an instance for a `const T` that is a reference": _of_box(
        "J<int&>::P* x", "Id<X<int&>*>::Q a", "X<int&>*", "", "f__6Box<i>FP5X<Ri>", lean=_J
    ),
    "one beside another that takes a `const` function": _of_two("const Fn x", "Fn* a", "f__FPFi_i"),
    "one that takes a `const` function beside another": _of_two("Fn x", "const Fn a", "f__FPCFi_i"),
    "one beside another that takes an instance for a `const` function": _of_two(
        "X<const Fn>* x", "X<Fn>* a", "f__FP7X<Fi_i>"
    ),
    "one beside another that takes an instance for a `const T` that is a reference": _of_two(
        "J<int&>::P* x", "X<int&>* a", "f__FP5X<Ri>", _J
    ),
    "one that takes an instance for a `const T` that is a reference": _of_two(
        "X<int&>* x", "J<int&>::P* a", "f__FP6X<CRi>", _J
    ),
    "a member declared behind another": _of_member("int f(char* a), f(int a);", *_MEMBER),
    "a member declared behind a bit field": _of_member("int k : 3, f(int a);", *_MEMBER),
    "a member declared by the name of a type": _of_member("Fn f;", "?f@?$Box@H@@QAAHH@Z", _MEMBER[1]),
    "a member declared by the name of a type of its class": _of_member(
        "typedef int Gn(T); int (*g)(T); Gn h, f;", "?f@?$Box@H@@QAAHH@Z", _MEMBER[1]
    ),
    "a member that is one of a template itself, beside a `volatile` one": _of_member(
        "int f(int a) volatile;", "", "f<i>__6Box<i>Fi"
    ),
    "a member beside a `volatile` one": _of_this("volatile ", "", *_MEMBER),
    "a `volatile` member": _of_this("", "volatile ", "?f@?$Box@H@@QCEHH@Z", "f__6Box<i>VFi"),
    "a `const` member beside a `const volatile` one": _of_this(
        "const volatile ", "const ", "?f@?$Box@H@@QBEHH@Z", "f__6Box<i>CFi"
    ),
}
_TWO = (
    "template<class T> struct Box { %s }; template<class T> int Box<T>::f(%s) {1;} template<class T> int"
    " Box<T>::f(%s) {2;}"
)
_REFS = "typedef int& R; template<class T> struct L { typedef int& U; typedef T V; }; "
_MAKER = (
    "template<class T> struct Box { T n; template<class U> int f(U a); %s };"
    " template<> int Box<int>::f(int a)%s {1;}"
)


def _of_ref(says: str, kept: str) -> tuple[str, dict[str, int]]:
    """What becomes of a `const` in the `P` of a template, if that is one of a reference."""
    return f"{_REFS}template<class T> struct J {{ {says} }}; int f(J<int&>::P* a) {{1;}} int f(char* a) {{2;}}", {
        f"f__FP{len(kept) + 3}X<{kept}>": 1,
        **{f"f__FP{len(one) + 3}X<{one}>": 0 for one in ("Ri", "CRi") if one != kept},
    }  # fmt: skip


# As in `overload_picks`.
OF_BOUND: tuple[tuple[str, dict[str, int]], ...] = (
    (_TWO % ("int f(const T a[4]); int f(T a[4]);", "const T a[4]", "T a[4]"), {
        "?f@?$Box@H@@QAEHQBH@Z": 1, "?f@?$Box@H@@QAEHQAH@Z": 2, "f__6Box<i>FPCi": 1, "f__6Box<i>FPi": 2,
        "f__7Box<Pi>FPCPi": 1, "f__7Box<Pi>FPPi": 2, "f__9Box<Fi_i>FPCFi_i": 1, "f__9Box<Fi_i>FPFi_i": 2,
        "f__7Box<Ci>FPCi": 0,
    }),
    (_TWO % ("int f(const T& a); int f(T& a);", "const T& a", "T& a"), {
        "?f@?$Box@H@@QAEHABH@Z": 1, "?f@?$Box@H@@QAEHAAH@Z": 2, "f__6Box<i>FRCi": 1, "f__6Box<i>FRi": 2,
        "f__9Box<A4_i>FRA4_Ci": 1, "f__9Box<A4_i>FRA4_i": 2, "f__9Box<Fi_i>FRCFi_i": 1, "f__9Box<Fi_i>FRFi_i": 2,
    }),
    (_TWO % ("int f(X<const T>* a); int f(X<T>* a);", "X<const T>* a", "X<T>* a"), {
        "?f@?$Box@H@@QAEHPAU?$X@$$CBH@@@Z": 1, "?f@?$Box@H@@QAEHPAU?$X@H@@@Z": 2, "f__6Box<i>FP5X<Ci>": 1,
        "f__6Box<i>FP4X<i>": 2, "f__7Box<Ri>FP6X<CRi>": 1, "f__7Box<Ri>FP5X<Ri>": 2, "f__9Box<Fi_i>FP8X<CFi_i>": 1,
        "f__9Box<Fi_i>FP7X<Fi_i>": 2, "?f@?$Box@AAH@@QAEHPAU?$X@AAH@@@Z": 0,
    }),
    # Which argument is that of a parameter tells its place, not its name, and of what is hidden nothing is told.
    ("template<class U, class T> struct Two { int f(T* a); int f(const T* a); }; template<class T, class U> int Two<T, "
     "U>::f(U* a) {1;} template<class T, class U> int Two<T, U>::f(const U* a) {2;}", {
        "f__9Two<Cc,i>FPi": 1, "f__9Two<Cc,i>FPCi": 2, "f__8Two<i,c>FPCc": 2, "f__8Two<i,c>FPc": 1,
    }),
    ("struct Ba { typedef char T; }; template<class T> struct Box : Ba { int f(T a); int f(T* a, int b); }; "
     "template<class T> int Box<T>::f(T a) {1;} template<class T> int Box<T>::f(T* a, int b) {2;}", {
        "?f@?$Box@H@@QAEHD@Z": 1, "?f@?$Box@H@@QAEHPADH@Z": 2, "f__6Box<i>Fc": 1, "f__6Box<i>FPci": 2,
    }),
    ("struct B0 { typedef char T; }; template<class U> struct Ba : B0 {}; template<class T> struct Box : Ba<T> { int "
     "f(T a); int f(T* a, int b); }; template<class T> int Box<T>::f(T a) {1;} template<class T> int Box<T>::f(T* a, "
     "int b) {2;}", {
        "?f@?$Box@H@@QAEHD@Z": 1, "?f@?$Box@H@@QAEHPADH@Z": 2, "f__6Box<i>Fi": 1, "f__6Box<i>FPii": 2,
    }),
    ("template<class T> struct Box { int n; }; template<class T> struct Box<T*> { int f(T a); int f(const T* a); int "
     "f(T* a) {3;} }; template<class T> int Box<T*>::f(T a) {1;} template<class T> int Box<T*>::f(const T* a) {2;}", {
        "f__7Box<Pi>Fi": 1, "f__7Box<Pi>FPCi": 2, "f__7Box<Pi>FPi": 3,
    }),
    ("template<class T, class U> struct Box { template<class V> int f(V* a, T b, U c); template<class V> int f(const"
     " V* a, T b, U c); }; template<class T, class U> template<class V> int Box<T, U>::f(V* a, T b, U c) {1;} "
     "template<class T, class U> template<class V> int Box<T, U>::f(const V* a, T b, U c) {2;}", {
        "f<i>__8Box<i,c>FPiic": 1, "f<i>__8Box<i,c>FPCiic": 2, "f<Ci>__8Box<i,c>FPCiic": 0, "f<i>__8Box<c,i>FPiic": 0,
    }),
    ("template<class T, int N> int f(T (&a)[N]) {1;} template<int N, class T> int f(T a, X<T>* b) {2;}", {
        "f<Ci,5>__FRA5_Ci": 1, "f<3,i>__FiP4X<i>": 2,
    }),
    ("template<class T> struct D2 { typedef T Q; typedef T* P; }; template<class T> struct Box { int f(typename"
     " D2<T>::Q a); int f(typename D2<T>::P a); }; template<class T> int Box<T>::f(typename D2<T>::Q a) {1;}"
     " template<class T>"
     "int Box<T>::f(typename D2<T>::P a) {2;}", {
        "?f@?$Box@H@@QAEHH@Z": 1, "?f@?$Box@H@@QAEHPAH@Z": 2, "f__6Box<i>Fi": 1, "f__6Box<i>FPi": 2,
    }),
    ("template<class T> int f(T (&a)[4]) {1;} template<class T> int f(const T (&a)[4]) {2;}", {
        "?f@@YAHAAY03$$CBH@Z": 0, "?f@@YAHAAY03H@Z": 1, "f<Ci>__FRA4_Ci": 0, "f<i>__FRA4_Ci": 2,
    }),
    ("template<class T> int f(T* a) {1;} template<class T> int f(const T* a) {2;}", {
        "?f@@YAHPBH@Z": 0, "?f@@YAHPAH@Z": 1, "f<i>__FPi": 1, "f<i>__FPCi": 2, "f<Ci>__FPCi": 0,
    }),
    # A `const` of a function is one for CodeWarrior alone, where that is a parameter too.
    ("int f(const Fn a) {1;} int f(char* a) {2;} int g(volatile Fn a) {3;} int g(const volatile Fn* a) {4;} int g(Fn&"
     " a) {5;} int g(const Fn& a) {6;} int h(int (*a)(const Fn)) {7;} int h(int (*a)(Fn)) {8;}", {
        "?f@@YAHP6AHH@Z@Z": 1, "f__FPCFi_i": 1, "f__FPFi_i": 0, "g__FPVFi_i": 3, "g__FPCVFi_i": 4, "g__FRFi_i": 5,
        "g__FRCFi_i": 6, "?g@@YAHP6AHH@Z@Z": 0, "h__FPFPCFi_i_i": 7, "h__FPFPFi_i_i": 8,
    }),
    # That of a reference is kept if only an argument of a template around makes the type one.
    _of_ref("typedef X<const T> P;", "CRi"), _of_ref("typedef T U; typedef X<const U> P;", "CRi"),
    _of_ref("typedef int& U; typedef X<const U> P;", "Ri"), _of_ref("typedef X<const R> P;", "Ri"),
    _of_ref("typedef X<const typename L<T>::U> P;", "CRi"), _of_ref("typedef X<const L<int&>::V> P;", "Ri"),
    _of_ref("typedef typename L<T>::U U; typedef X<const U> P;", "CRi"),
    _of_ref("typedef typename L<int&>::V U; typedef X<const U> P;", "Ri"),
    _of_ref("struct In { typedef T U; }; typedef X<const typename In::U> P;", "CRi"),
    _of_ref("typedef int& U; typedef X<const typename J<T>::U> P;", "Ri"),
    _of_ref("typedef const T Q; typedef X<volatile Q> P;", "CVRi"),
    (f"{_REFS}int f(X<const L<int&>::V>* a) {{1;}} int f(X<int>* a) {{2;}}", {"f__FP5X<Ri>": 1, "f__FP6X<CRi>": 0}),
    # One statement may declare several members, and a type alone one. Each has its own qualifiers.
    (_MAKER % ("int f(char* a), f(int a);", ""), {"f__6Box<i>Fi": 1, "f<i>__6Box<i>Fi": 0}),
    (_MAKER % ("int f(char* a), f(float a);", ""), {"f__6Box<i>Fi": 0, "f<i>__6Box<i>Fi": 1}),
    (_MAKER % ("virtual int f(char* a) = 0, f(int a) = 0;", ""), {"f__6Box<i>Fi": 1, "f<i>__6Box<i>Fi": 0}),
    (_MAKER % ("int f(char* a), *g(int a);", ""), {"f__6Box<i>Fi": 0, "f<i>__6Box<i>Fi": 1}),
    (_MAKER % ("Fn g, f;", ""), {"f__6Box<i>Fi": 1, "f<i>__6Box<i>Fi": 0}),
    (_MAKER % ("typedef int Gn(char*); Gn f;", ""), {"f__6Box<i>Fi": 0, "f<i>__6Box<i>Fi": 1}),
    (_MAKER % ("int f(int a) volatile, f(char* a);", ""), {"f__6Box<i>Fi": 0, "f<i>__6Box<i>Fi": 1}),
    (_MAKER % ("int f(int a) const volatile;", " volatile const"), {"f__6Box<i>CVFi": 1, "f<i>__6Box<i>CVFi": 0}),
    (_MAKER % ("int f(int a) const;", " volatile"), {"f__6Box<i>VFi": 0, "f<i>__6Box<i>VFi": 1}),
    ("struct V { int f(int a); int f(int a) const; int f(int a) volatile; int f(int a) const volatile; }; int V::f(int"
     " a) {1;} int V::f(int a) const {2;} int V::f(int a) volatile {3;} int V::f(int a) const volatile {4;}", {
        "?f@V@@QAEHH@Z": 1, "?f@V@@QBEHH@Z": 2, "?f@V@@QCEHH@Z": 3, "?f@V@@QDEHH@Z": 4, "f__1VFi": 1, "f__1VCFi": 2,
        "f__1VVFi": 3, "f__1VCVFi": 4,
    }),
    # What a template is for some arguments is still found for all that may be these.
    ("template<class T> struct I { typedef float P; }; template<class T> struct I<T[4]> { typedef int P; }; template<> "
     "struct I<char[7]> { typedef char P; }; int f(I<const int[4]>::P a) {1;} int f(I<char[7]>::P* a) {2;} int "
     "g(I<int*>::P a) {3;} int g(int a) {4;}", {"f__Fi": 1, "g__Ff": 3, "g__Fi": 4}),
    ("template<class T> struct I { typedef float P; }; template<class T> struct I<X<T> > { typedef int P; }; template<>"
     "struct I<X<char>*> { typedef char P; }; int f(I<X<int> >::P a) {1;} int f(float a) {2;} int g(I<X<int>*>::P a) "
     "{3;} int g(int a) {4;}", {"f__Fi": 1, "f__Ff": 2, "g__Ff": 3, "g__Fi": 4}),
)  # fmt: skip
_I = (
    "template<class T> struct I { typedef float P; }; template<class T> struct X;"
    " template<class T, class U> struct Y; "
)
# What a header has ahead, a specialization that it may say many times, each with another number for `#`, and what
# a function takes that asks for as many instances.
ASKED_FOR = (
    (_I, "template<> struct I<char[#]> { typedef int P; };", "I<int[#]>::P a#"),
    (_I, "template<> struct I<char[#]> { typedef int P; };", "I<char[1000 + #]>::P a#"),
    (_I, "template<> struct I<X<X<char[#]>*> > { typedef int P; };", "I<X<X<int[#]>*> >::P a#"),
    (f"{_I}template<int N> struct Z;", "template<> struct I<Z<#> > { typedef int P; };", "I<Z<1000 + #> >::P a#"),
    (f"{_I}template<int N> struct Z;", "template<> struct I<Y<X<Z<#> >, T#> > { typedef int P; };",
     "I<Y<X<Z<1000 + #> >, T#> >::P a#"),
    (_I, "struct S#; template<> struct I<int (*)(X<S#>*)> { typedef int P; };", "I<int (*)(X<const S#>*)>::P a#"),
    (_I, "struct S#; template<class T> struct I<Y<T, S#> > { typedef int P; }; template<class T> struct I<Y<S#, T> >"
     " { typedef int P; };", "I<Y<int, X<S#> > >::P a#"),
    (f"{_I}template<class T> struct Box {{ typedef T* P; }};", "struct S#; template<> struct Box<X<S#> > {"
     " int f(int a); };", "Box<X<const S#> >::P a#"),
)
