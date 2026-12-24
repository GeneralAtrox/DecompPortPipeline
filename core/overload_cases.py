"""The units and texts for `overload_plants`: a function beside another of its name, whatever hides
which of the two is the target. The symbols are those that MSVC 6.5 and CodeWarrior GC 2.6 gave.
"""
from __future__ import annotations

from typing import NamedTuple

KNOWN = "extern int q(int);\n"
# Whether `Id<float>` is what the second line says can't be told, as the size is not.
OPEN = (
    "template<class T> struct Id { typedef T Q; };\ntemplate<int N> struct Size { typedef char P; };\n"
    "template<> struct Size<1> { typedef char P; };\ntemplate<> struct Id<Size<sizeof(char)>::P> { typedef int Q; };\n"
)
_FREE, _MEMBER = ("?f@@YAHH@Z", "f__Fi"), ("?f@V@@QAEHH@Z", "f__1VFi")  # of MSVC and CodeWarrior
_CONST = ("?f@V@@QBEHH@Z", "f__1VCFi")


class Unit(NamedTuple):
    """`sibling` is the overload, whose `$` is where a worker may write, and `own` the target, with
    a `$` too, for what is `filled` in, or nothing if it can't be told that it is the target. `lean` is the
    header. A compiler without a symbol does not take the unit."""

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
_U = "struct U { int f(int a); };"
_X = "template<class T> struct X { T* p; int f(int a); };\ntypedef int Fn(int);\nstruct S { int n; };\n"
_X_CHAR = "template<> int X<char>::f(int a) { return a$; }\n"
_TWO_MEANINGS = (
    "namespace A { typedef int T; typedef char U; }\nnamespace B { typedef float U; typedef short T; }\n"
)
_BOX = "template<int N> struct Box { int n; int f(int a); };\n"
_BOX_8 = ("?f@?$Box@$07@@QAEHH@Z", "f__6Box<8>Fi")


_ID = "template<class T> struct Id { typedef T P; };\ntemplate<class U> struct Id2 { typedef U Q; };\n"
_V_BOTH = _CLASS.format("inline int f(float x); int f(int a);")
_V_FLOAT_2, _V_INT_2 = _V_FLOAT.replace("float x", "Id2<float>::Q x"), _V_INT.replace("int a", "Id2<int>::Q a")
_TWO_BASES = (
    "struct Real {{ typedef {} P; }};\nstruct Other {{ typedef {} P; }};\ntypedef Other T;\n"
    f"template<class T> struct X : T {{{{}}}};\n{_ID.replace('{', '{{').replace('}', '}}')}"
)
_FRIEND = (
    "struct {}::Inner {{ int n; friend int f(int a) {{ return f(1.5f) + q(a)$; }} }};\n"
    "typedef int (*Pf)(int);\nPf g() {{ return &{}f; }}\n"
)
_F_FLOAT_2 = _F_FLOAT.replace("float x", "Id2<float>::Q x")
_BOXED = Unit(
    "int f(Box<char>* x) { return x->n$; }\n",
    "int f(Box<int>* a) { Box<char> b; b.n = 1; return f(&b) + q(a->n)$; }\n",
    ("?f@@YAHPAU?$Box@H@@@Z", "f__FP6Box<i>"),
    "template<class T> struct Box { T n; int m(int); };\n$int f(Box<char>* x);\nint f(Box<int>* a);\n",
)


def _of_type(parameter: str, value: str, *symbols: str) -> Unit:
    own = f"int f({parameter}) {{ return f(1.5f) + q({value})$; }}\n"
    return Unit(_F_FLOAT, own, symbols, f"{_X}int f(float x);\n")


def _of_scope(written: str, header: str, *symbols: str) -> Unit:
    """`U::f` of some scope, by another name of that, which calls the `U::f` of none."""
    own = f"int {written}::f(int a) {{ ::U u; return u.f(a) + q(a)$; }}\n"
    lean = f"{header}\n{_U.replace('int f', 'inline int f')}\n"
    return Unit("int U::f(int a) { return a$; }\n", own, symbols, lean)


def _in_c(sibling: str, call: str, lean: str) -> Unit:
    """A function of C, beside one of C++ that takes the same."""
    own = f"int f(int a) {{ {call} + q(a)$; }}\n"
    return Unit(f"{sibling}\n", own, ("_f", "f"), f'extern "C" int f(int a);\n{lean}\n')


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
    "a member beside that of a namespace whose other name has another": _of_scope(
        "C::U", f"namespace A {{ {_U} }}\nnamespace B = A;\nnamespace C = B;",
        "?f@U@A@@QAEHH@Z", "f__Q21A1UFi",
    ),
    "a member beside that of a namespace with another name, in one with another": _of_scope(
        "K::U", f"namespace A {{ namespace B {{ {_U} }} }}\nnamespace L = A;\nnamespace K = L::B;",
        "?f@U@B@A@@QAEHH@Z", "f__Q31A1B1UFi",
    ),
    "a member beside that of a typedef through another name of a namespace": _of_scope(
        "MyU", f"namespace M {{ {_U} }}\nnamespace L = M;\ntypedef L::U MyU;",
        "?f@U@M@@QAEHH@Z", "f__Q21M1UFi",
    ),
    "a member beside that of a typedef through the typedef of a class": _of_scope(
        "MyU", f"typedef struct tagOuter {{ {_U} }} Outer;\ntypedef Outer::U MyU;",
        "?f@U@tagOuter@@QAEHH@Z", "f__Q28tagOuter1UFi",
    ),
    "a member with a call in the type that it gives, beside one that gives a type of its name": Unit(
        "Box<sizeof(f(0))> Other::f(float x) { BoxN b; b.n = (int)x$; return b; }\n",
        "RNs::f (V::f)(int a) { Other o; return o.f(1.5f).n + q(a)$; }\n", _MEMBER,
        "int f(int a);\nnamespace RNs { typedef int f; }\ntemplate<int N> struct Box { int n; };\n"
        "typedef Box<sizeof(int)> BoxN;\nstruct Other { inline Box<sizeof(int)> f(float x); };\n"
        + _CLASS.format("int f(int a);"),
    ),
    "a function of a namespace beside one of C": _in_c(
        "namespace N { int f(int a) { return a$; } }", "return N::f(a)", "namespace N { int f(int a); }"
    ),
    "a member of a class without a tag beside a function of C": _in_c(
        "int S::f(int a) { return a$; }", "S s; return s.f(a)", "typedef struct { int n; int f(int a); } S;"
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
    "a `static` one that only the target will call": Unit(
        "static int f(B::U x) { return q((int)x) + 1$; }\n", "int f(A::T a) { return 0$; }\n",
        lean=_TWO_MEANINGS,
        filled=" + f(1.5f) + f((float)q(a))",
    ),
    # What a name stands for is told from where it is declared, and what is declared ahead of that.
    "a member of a namespace's other name, in one with the same": Unit(
        "int M::L::f(int a) { return a$; }\n", "int f(int a) { return M::L::f(a) + q(a)$; }\n", ("_f", "f"),
        'typedef int F(int);\nextern "C" F f;\nnamespace A { extern "C" int f(int a); }\n'
        "namespace M { namespace A { inline int f(int a); } namespace L = A; }\n",
    ),
    "a member of a typedef in a namespace, which a `using` names": Unit(
        "using M::MyU;\nint MyU::f(int a) { return a$; }\n",
        "int A::U::f(P::T a) { MyU u; return u.f(a) + q(a)$; }\n", ("?f@U@A@@QAEHH@Z", "f__Q21A1UFi"),
        "namespace P { typedef int T; }\nnamespace Q { typedef short T; }\n"
        "namespace A { struct U { int f(P::T a); }; }\n"
        "namespace M { namespace A { struct U { inline int f(int a); }; } typedef A::U MyU; }\n",
    ),
    "one that takes the class of an inner namespace beside that of an outer": Unit(
        "int M::f(A::U* a) { return a->n$; }\n",
        "int M::f(X::U* a) { M::A::U u; u.n = 1; return f(&u) + q(a->n)$; }\n",
        ("?f@M@@YAHPAUU@A@@@Z", "f__1MFPQ21A1U"), "namespace A { struct U { int n; }; }\n"
        "namespace M { namespace A { struct U { int n; }; } inline int f(A::U* a); int f(::A::U* a); }\n"
        "namespace X { using namespace ::A; }\n",
    ),
    "one beside a target that takes what the parameter of a template stands for": Unit(
        _V_FLOAT, _V_INT.replace("int a", "X<int>::P a"), _MEMBER,
        "typedef float T;\ntemplate<class T> struct X { typedef T P; };\n"
        + _CLASS.format("int f(float x); int f(X<int>::P a);"),
    ),
    "one of C that is declared by a type, behind another": Unit(
        "int N::f(int a) { return a$; }\n", "int f(int a) { return N::f(a) + q(a)$; }\n", ("_f", "f"),
        'typedef int F(int);\nextern "C" { F g, f; }\nnamespace N { int f(int a); }\n',
    ),
    "a member beside a `static` one": Unit(
        "int V::f(B::U x) { return q((int)x) + n$; }\n",
        "int V::f(A::T a) { V v; v.n = 1; return v.f(1.5f) + q(a)$; }\n", ("?f@V@@SAHH@Z", "f__1VFi"),
        _TWO_MEANINGS + _CLASS.format("int f(B::U x); static int f(A::T a);"),
    ),
    "an instance behind a `::template`": Unit(
        "template<> int ::template f<char>(char a) { return a$; }\n",
        "template<> int ::template f<int>(int a) { return f<char>(1) + q(a)$; }\n", ("", "f<i>__Fi"),
        "template<class T> int f(T a);\n",
    ),
    "a member in parentheses behind a type with the name of its namespace": Unit(
        "N::N (V::f(float x)) { return (int)x$; }\n", "N::N (V::f(int a)) { return f(1.5f) + q(a)$; }\n",
        _MEMBER, "namespace N { typedef int N; }\n" + _CLASS.format("N::N f(float x); N::N f(int a);"),
    ),
    "a member of an instance for a number that is shifted": Unit(
        "int OtherBox<8 >> 1>::f(int a) { return a$; }\n",
        "int Box<K>::f(int a) { OtherBox<4> o; return o.f(a) + q(a)$; }\n", _BOX_8,
        f"{_BOX.replace('Box', 'OtherBox')}{_BOX}enum {{ K = 8 }};\n",
    ),
    "a member of two instances for numbers that are shifted": Unit(
        "int Box<8 >> 1>::f(int a) { return a$; }\n",
        "int Box<0x10 >> 1>::f(int a) { Box<4> o; return o.f(a) + q(a)$; }\n", _BOX_8, _BOX,
    ),
    "a member of an instance for a number beside that for an octal one": Unit(
        "int Box<K>::f(int a) { return a$; }\n",
        "int Box<010>::f(int a) { Box<10> o; return o.f(a) + q(a)$; }\n", _BOX_8,
        f"enum {{ K = 10 }};\n{_BOX}",
    ),
    "a member with a call in the `__typeof__` that it gives": Unit(
        "__typeof__(f(0)) V::f(float x) { return (int)x$; }\n",
        "__typeof__(f(0)) V::f(int a) { return f(1.5f) + q(a)$; }\n", ("", _MEMBER[1]),
        "int f(int a);\n" + _CLASS.format("int f(float x); int f(int a);"),
    ),
    # What the text leaves open is never known to be the same, and what an instance has is told.
    "a member of two instances for numbers that are shifted to the left": Unit(
        "int Box<1 << 2>::f(int a) { return a$; }\n",
        "int Box<1 << 3>::f(int a) { Box<4> o; return o.f(a) + q(a)$; }\n", _BOX_8,
        _BOX + "template<> struct Box<4> { int n; inline int f(int a); };\n",
    ),
    "a member of an instance whose `<` can't be paired": Unit(
        "int OtherBox<1<2>::f(int a) { return a$; }\n",
        "int Box<8>::f(int a) { OtherBox<1> o; return o.f(a) + q(a)$; }\n", _BOX_8,
        f"{_BOX.replace('Box', 'OtherBox')}{_BOX}",
    ),
    "one beside a member of what an instance calls its class, and another class's is `inline`": Unit(
        "int Real::f(Id<float>::P x) { return (int)x$; }\n",
        "int Alias::f(int a) { return f(1.5f) + q(a)$; }\n", ("?f@Real@@QAEHH@Z", "f__4RealFi"),
        f"{_ID}struct Unrelated {{ int f(int a); }};\ninline int Unrelated::f(int a) {{ return a; }}\n"
        "struct Real { int n; inline int f(float x); int f(int a); };\ntypedef Id<Real>::P Alias;\n",
    ),
    "a member beside a target of a type for which another instance has an `inline` one": Unit(
        _V_FLOAT_2, _V_INT.replace("int a", "Id<int>::P a"), _MEMBER,
        _ID + _CLASS.format("inline int f(Id<short>::P s); inline int f(float x); int f(int a);"),
    ),
    "one of a namespace beside a target of a type whose name was another ahead of it": Unit(
        "int M::f(Id2<float>::Q x) { return (int)x$; }\n",
        "namespace M { int f(Num a) { return f(1.5f) + q(a)$; } }\n", ("?f@M@@YAHH@Z", "f__1MFi"),
        f"{_ID}typedef short Num;\nnamespace M {{ inline int f(Num s); inline int f(float x);"
        " typedef int Num; int f(Num a); }\n",
    ),
    "a member of a type from the base that a parameter stands for": Unit(
        _V_FLOAT.replace("float x", "X<Real>::P x"), _V_INT_2, _MEMBER,
        _TWO_BASES.format("float", "int") + _V_BOTH,
    ),
    "a member beside a target of a type from the base that a parameter stands for": Unit(
        _V_FLOAT_2, _V_INT.replace("int a", "X<Real>::P a"), _MEMBER,
        _TWO_BASES.format("int", "float") + _V_BOTH,
    ),
    "a member of a type that another instance of its template says itself": Unit(
        _V_FLOAT.replace("float x", "X<float>::P x"), _V_INT_2, _MEMBER,
        f"{_ID}template<class T> struct X : Id<T> {{}};\ntemplate<> struct X<char> {{ typedef int P; }};\n"
        + _V_BOTH,
    ),
    "one of an instance by its own short name": Unit(
        "int f(X<char>::Self* x) { return x->n$; }\n",
        "int f(X<int>::Self* a) { X<char> x; x.n = 1; return f(&x) + q(a->n)$; }\n",
        ("?f@@YAHPAU?$X@H@@@Z", "f__FP4X<i>"),
        "template<class T> struct X { T n; typedef X Self; };\ninline int f(X<char>::Self* x);\n"
        "int f(X<int>* a);\n",
    ),
    "one beside a friend in a class of a class": Unit(
        _F_FLOAT_2, _FRIEND.format("Outer", ""),
        lean=f"{_ID}inline int f(float x);\nint f(int a);\nstruct Outer {{ struct Inner; }};\n",
    ),
    "one of a namespace beside a friend in a class of it": Unit(
        _F_FLOAT_2.replace(" f(", " N::f("), _FRIEND.format("N", "N::"), ("?f@N@@YAHH@Z", "f__1NFi"),
        f"{_ID}namespace N {{ inline int f(float x); int f(int a); struct Inner; }}\n",
    ),
    "one of an instance beside a typedef for a pointer to its member": _BOXED._replace(
        lean=_BOXED.lean.replace("$", "typedef int Box<char>::*PM;\n")
    ),
    "one of an instance beside a typedef for a pointer to its function": _BOXED._replace(
        lean=_BOXED.lean.replace("$", "typedef int (Box<char>::*PMF)(int);\n")
    ),
    "a member of a type that is also what a template takes if nothing is said": Unit(
        _V_FLOAT.replace("float x", "X<int>::M x"), _V_INT_2, _MEMBER,
        f"typedef float Real;\n{_ID}template<class T = Real> struct X {{ typedef Real M; }};\n{_V_BOTH}",
    ),
    # These two were never wrong. A name that is only looked up in the scopes around would make them so.
    "one of a namespace beside that of another name for the outer, from ahead of it": Unit(
        "int M::A::f(int a) { return a$; }\n", "int M::L::f(int a) { return M::A::f(a) + q(a)$; }\n",
        ("?f@A@@YAHH@Z", "f__1AFi"), "namespace A { int f(int a); }\n"
        "namespace M { namespace L = A; namespace A { inline int f(int a); } }\n",
    ),
    "one beside a target that takes a type of its class's own base": Unit(
        _V_FLOAT, _V_INT.replace("int a", "T a"), _MEMBER, "typedef float T;\nstruct B { typedef int T; };\n"
        + _CLASS.format("int f(float x); int f(T a);").replace("struct V", "struct V : B"),
    ),
}  # fmt: skip
