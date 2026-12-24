"""Units and heads for `overload_plants` in which it is hard to tell whether a `<` is a bracket: beside
one that compares in what a constructor sets, a default or the type of a conversion, or where both
readings are possible until the names are looked up. The head of the target says that it is not the
`inline` overload, whose own type stays open, and so whoever can't read it takes the other.
"""
from __future__ import annotations

from core.overload_cases import Unit

_OPEN = "template<class T> struct Id { typedef T Q; };\ntemplate<> struct Id<char> { typedef int Q; };\n"
_K, _BOX = "struct K { int n; };\n", "template<int N> struct Box { int n; };\n"
# `X<Y<8 >> b, Z < W < 2> >` is an `X<Y<4, 1> >`, but not if `Z` and `W` are templates.
_XY = (
    f"{_OPEN}enum {{ b = 1, Z = 3, W = 2 }};\ntemplate<int A, int B> struct Y {{ int n; }};\n"
    "template<class T> struct X { int n; };\n"
)
_TWICE = "X<Y<8 >> b, Z < W < 2> >* a"
_F_XY = ("?f@@YAHPAU?$X@U?$Y@$03$00@@@@@Z", "f__FP10X<6Y<4,1>>")
_F_OUTER = ("?f@@YAHPAU?$Outer@$03D@@@Z", "f__FP10Outer<4,c>")
_FOO = f"{_XY}struct Foo {{ int m_a, m_b; inline Foo(float x); Foo(X<Y<4, 1> >* a); }};\n"


def _of_foo(sets: str, taken: str = _TWICE) -> Unit:
    """A constructor, and what it sets."""
    return Unit(
        "Foo::Foo(Id<float>::Q x) : m_a((int)x$), m_b(0) {}\n", f"Foo::Foo({taken}) : {sets} {{ m_a = q(a->n)$; }}\n",
        ("??0Foo@@QAE@PAU?$X@U?$Y@$03$00@@@@@Z", "__ct__3FooFP10X<6Y<4,1>>"), _FOO,
    )  # fmt: skip


def _of_default(kind: str, value: str, *symbols: str, header: str = "") -> Unit:
    """A function with one more parameter, which has a default."""
    more = kind if "(" in kind else f"{kind} c"
    lean = f"{_XY}{header}inline int f(float x, {more});\nint f(X<Y<4, 1> >* a, {more});\n"
    return Unit(
        f"int f(Id<float>::Q x, {more}) {{ return (int)x$; }}\n",
        f"int f({_TWICE}, {more} = {value}) {{ return q(a->n)$; }}\n", symbols, lean,
    )  # fmt: skip


def _of_free(taken: str, header: str, *symbols: str) -> Unit:
    said = f"inline int f(float x);\nint f({taken});\n"
    return Unit("int f(Id<float>::Q x) { return (int)x$; }\n", f"int f({taken}) {{ return f(1.5f) + q(a->n)$; }}\n",
                symbols, header + said)  # fmt: skip


def _of_conversion(written: str, value: str, header: str, *symbols: str) -> Unit:
    """`S::operator T()`, beside one to a `float`."""
    lean = f"{_BOX}{header}struct S {{ int n; inline operator float(); operator {written}(); }};\n"
    own = f"S::operator {written}() {{ {value} }}\n"
    return Unit("S::operator float() { return (float)(n$); }\n", own, symbols, lean)


_H = "template<int A, int B> inline int h(int x) { return x + A + B; }\n"


def _of_template(function: str, header: str, *symbols: str) -> Unit:
    """A function whose type has a list behind the name of a function that is a template. Both types stay
    open, so that the other has to say itself that it is `inline`."""
    lean = (
        f"{_OPEN}enum {{ b = 1 }};\ntemplate<class T> struct Var {{ enum {{ K = 1 }}; }};\n{header}"
        "template<int A, class U = char> struct Outer { int n; };\ninline int f(float x);\nint f(Outer<4>* a);\n"
    )
    own = f"int f(Outer<sizeof {function}<8 >> b, Var<int>::K < 2>(0)>* a) {{ return f(1.5f) + q(a->n)$; }}\n"
    return Unit("inline int f(Id<float>::Q x) { return (int)x$; }\n", own, symbols, lean)


# The same `<` as those of `_of_template` where the name ahead of the first is that of no template: then there are
# three arguments, `sizeof h < 8 >> b`, `sizeof Var<int>::K<2>(0)` and 1.
_COMPARED = "Outer<sizeof {} < 8 >> b, sizeof Var<int>::K<2>(0), 1>"
_BRACKETS = "Outer<sizeof {}<8 >> b, Var<int>::K < 2>(0)>"
_F_COMPARED = ("?f@@YAHPAU?$Outer@$0A@$03$00@@@Z", "f__FP12Outer<0,4,1>")


def _of_compared(taken: str, header: str, *symbols: str) -> Unit:
    """A function that takes a list in which `_COMPARED` compares, maybe behind an `int h`."""
    first, given, used = ("int h, ", "h, ", "h") if taken.startswith("int h, ") else ("", "", "a->n")
    lean = (
        f"{_OPEN}enum {{ b = 1 }};\n"
        "template<class T> struct Var { template<int N> struct K { K(int); int m; }; };\n"
        f"{header}template<int A, int B, int C = 9> struct Outer {{ int n; }};\n"
        f"inline int f({first}float x);\nint f({taken.replace('$', 'Outer<0, 4, 1>')});\n"
    )
    own = f"int f({taken.replace('$', _COMPARED.format('h'))}) {{ return f({given}1.5f) + q({used})$; }}\n"
    return Unit(f"inline int f({first}Id<float>::Q x) {{ return (int)x$; }}\n", own, symbols, lean)


def _of_object(written: str, header: str, is_template: bool) -> Unit:
    """One with the member `h` of an object, beside another `h` that is what the member is not."""
    header = f"{header}extern G g;\nextern G* p;\n"
    if is_template:  # MSVC 6.5 takes no such list
        return _of_template(written, f"enum {{ h = 5 }};\n{header}", "", _F_OUTER[1])
    unit = _of_compared("$* a", f"{_H}{header}", *_F_COMPARED)
    return unit._replace(own=unit.own.replace("sizeof h <", f"sizeof {written} <"))


_G, _G_OF_H = "struct G { int h; };\n", f"struct G {{ int m; {_H.replace('inline ', '')} }};\n"
HEADED = {
    "one whose head can be read in two ways": _of_free(_TWICE, _XY, *_F_XY),
    "a constructor that sets one more to what is compared": _of_foo("m_a(0), m_b(1 < 2)"),
    "a constructor that sets the first to what is compared": _of_foo("m_a(1 < 2), m_b(3 > 2)"),
    "a constructor that sets one to what a template gives": _of_foo("m_a(sizeof(Y<1, 2>) > 4), m_b(sizeof(X<int>))"),
    "one with a function of a template as a default": _of_default(
        "int (*c)(int)", "&helper<int>", "?f@@YAHPAU?$X@U?$Y@$03$00@@@@P6AHH@Z@Z", "f__FP10X<6Y<4,1>>PFi_i",
        header="template<class T> inline int helper(T v) { return (int)v; }\n",
    ),
    "one with a default that is compared": _of_default(
        "int", "b < Z", "?f@@YAHPAU?$X@U?$Y@$03$00@@@@H@Z", "f__FP10X<6Y<4,1>>i"
    ),
    "one with a cast that is compared as a default": _of_default(
        "int", "static_cast<int>(b) < Z", "?f@@YAHPAU?$X@U?$Y@$03$00@@@@H@Z", "f__FP10X<6Y<4,1>>i"
    ),
    "one with a size that is compared as a default": _of_default(
        "int", "sizeof(X<int>) > sizeof(Y<1, 2>)", "?f@@YAHPAU?$X@U?$Y@$03$00@@@@H@Z", "f__FP10X<6Y<4,1>>i"
    ),
    "one of a type of a template whose number is compared and shifted": Unit(
        "int M::f(T* x) { return (int)*x$; }\n",
        "int M::f(Id<int>::Q* a) { float v = 1.5f; return f(&v) + q(*a)$; }\n", ("?f@M@@YAHPAH@Z", "f__1MFPi"),
        f"{_OPEN}enum {{ K = 1 }};\ntemplate<int N> struct X {{ typedef float P; }};\n"
        "namespace M {\n    typedef X<1 < 8 >> K && K < 2>::P T;\n    inline int f(float* x);\n    int f(int* a);\n}\n",
    ),
    # Where a class is hidden by an enumerator that stands ahead of the head.
    "one of an enumerator, which is declared only": Unit(
        "namespace M { template<> int h<K>(int x) { return x$; } }\n",
        "namespace M { template<> int h<J>(int a) { return h<K>(a) + q(a)$; } }\n", ("", "h<5>__1MFi"),
        f"{_K}namespace M {{\n    enum {{ K = 4, J = 5 }};\n    template<class T> int h(int a);\n"
        "    template<int N> int h(int a);\n    template<> inline int h<K>(int x);\n"
        "    template<> int h<J>(int a);\n}\n",
    ),
    "one of an enumerator that takes a function": Unit(
        "namespace M { template<> int h<K>(int x, int (*cb)(int)) { return x$; } }\n",
        "namespace M { template<> int h< ::K >(Id<int>::Q a, int (*cb)(int)) { return h<4>(a, cb) + q(a)$; } }\n",
        ("", "h<1K>__1MFiPFi_i"),
        f"{_OPEN}{_K}namespace M {{\n    enum {{ K = 4 }};\n    template<class T> int h(int a, int (*cb)(int));\n"
        "    template<int N> int h(int a, int (*cb)(int));\n"
        "    template<> inline int h<4>(int x, int (*cb)(int));\n}\n",
    ),
    "one of an enumerator that is told by the one ahead of it": Unit(
        "int M::f(Id<float>::Q x) { return (int)x$; }\n",
        "int M::f(Box<J>* a) { return f(1.5f) + q(a->n)$; }\n", ("?f@M@@YAHPAU?$Box@$04@@@Z", "f__1MFP6Box<5>"),
        f"{_OPEN}{_BOX}enum {{ K = 9 }};\nnamespace M {{\n    enum {{ K = 4, J = K + 1 }};\n"
        "    inline int f(float x);\n    int f(Box<5>* a);\n}\n",
    ),
    "one of a class that only a `typedef` names": Unit(
        "int M::S::f(Id<float>::Q x) { return (int)x$; }\n",
        "int M::S::f(Box<K>* a) { return f(1.5f) + q(a->n)$; }\n",
        ("?f@S@M@@QAEHPAU?$Box@$03@@@Z", "f__Q21M1SFP6Box<4>"),
        f"{_OPEN}{_BOX}enum {{ K = 5 }};\nnamespace M {{\n    typedef struct {{\n        enum {{ K = 4 }};\n"
        "        int n;\n        inline int f(float x);\n        int f(Box<4>* a);\n    } S;\n}\n",
    ),
    "a conversion to a template of a size": _of_conversion(
        "Box<sizeof(int)>", "Box<4> b; b.n = q(n)$; return b;", "", "??BS@@QAE?AU?$Box@$03@@XZ", "__op6Box<4>__1SFv"
    ),
    "a conversion to a template of a number that is compared": _of_conversion(
        "Box<(3 > 2)>", "Box<1> b; b.n = q(n)$; return b;", "", "??BS@@QAE?AU?$Box@$00@@XZ", "__op6Box<1>__1SFv"
    ),
    "a conversion to a pointer to a template of a namespace": _of_conversion(
        "::N::Box<sizeof(int)>*", "return (::N::Box<4>*)(q(n)$);",
        "namespace N { template<int N> struct Box { int n; }; }\n",
        "??BS@@QAEPAU?$Box@$03@N@@XZ", "__opPQ21N6Box<4>__1SFv",
    ),
    "one of a function that is a template": _of_template("h", _H, *_F_OUTER),
    "one of a function that is a template, beside one that is none": _of_template(
        "h", f"{_H}int h(float x);\n", *_F_OUTER
    ),
    "one of a member that is a template": _of_template(
        "M::h", f"struct M {{ {_H.replace('inline', 'static')} }};\n", "", _F_OUTER[1]
    ),
    "one of a function of another namespace that is a template": _of_template(
        "h", f"namespace M {{ {_H} }}\nusing M::h;\n", "", _F_OUTER[1]
    ),
    "one of a member of an object, beside a template": _of_object("g.h", _G, False),
    "one of a member behind a pointer, beside a template": _of_object("p->h", _G, False),
    "one of a member of a scope of an object, beside a template": _of_object(
        "g.A::h", "struct A { int h; };\nstruct G : A {};\n", False
    )._replace(symbols=("", _F_COMPARED[1])),
    "one of a member of an object that is a template": _of_object("g.h", _G_OF_H, True),
    "one of a member behind a pointer that is a template": _of_object("p->h", _G_OF_H, True),
    # MSVC 6.5 sees a parameter in what stands behind it, and CodeWarrior does not.
    "one of a parameter that hides a template": _of_compared(
        "int h, $* a", _H, "?f@@YAHHPAU?$Outer@$0A@$03$00@@@Z", ""
    ),
    "one of a parameter that hides a template from what another takes": _of_compared(
        "int h, int (*c)($* a)", _H, "?f@@YAHHP6AHPAU?$Outer@$0A@$03$00@@@Z@Z", ""
    ),
    "a conversion of an instance that another conversion counts": Unit(
        "template<> inline S<1>::operator Id<float>::Q() { return (float)(n$); }\n",
        "template<> S<sizeof(g_h.operator char())>::operator int() { return (int)((float)(*this)) + q(n)$; }\n",
        ("", "__opi__4S<1>Fv"),
        f"{_OPEN}struct Helper {{ operator char(); }};\nextern Helper g_h;\n"
        "template<int N> struct S { int n; inline operator float(); operator int(); };\n",
    ),
}  # fmt: skip
# Heads that have a `>>`, or a `<` that compares, and how they are read: `<?` and `>?` compare, and `<>` is ahead of
# arguments that stand as they are, since they can be read in two ways. Of one of a template this is what
# stands in its list, and else all of it.
HEADS = {
    "Wrap<X<1 < 8 >> K && K < 2> >::P T": "Wrap < <> X < 1 < 8 >> K & & K < 2 > > :: P T",
    "Deep<Wrap<X<K < 8 >> J && J < 2> > >::P T": "Deep < Wrap < <> X < K < 8 >> J & & J < 2 > > > :: P T",
    "Wrap<Wrap<X<8 >> K < 3, K < 2> > >::P T": "Wrap < Wrap < <> X < 8 >> K < 3 , K < 2 > > > :: P T",
    "struct Outer<Wrap<X<K < 8 >> J, M < 2> > >": "struct Outer < Wrap < <> X < K < 8 >> J , M < 2 > > >",
    "template<class T = Wrap<X<8 >> K < 3 && 1 < 2> >, class U = int> struct Y":
        "class T = Wrap < X < 8 >> K <? 3 & & 1 <? 2 > > , class U = int",
    "template<class T = Deep<Wrap<X<K < 8 >> J && J < 2> > >, class U = int> struct Y":
        "class T = Deep < Wrap < <> X < K < 8 >> J & & J < 2 > > > , class U = int",
    "template<int A = 1 < 2, class U = Box<int> S<3>::*, class W = int> struct X":
        "int A = 1 <? 2 , class U = Box < int > S < 3 > :: * , class W = int",
    "template<int A = 1 < 2, class U = X<Box<int> S::*>, class W = int> struct X":
        "int A = 1 <? 2 , class U = X < Box < int > S :: * > , class W = int",
    "template<int A = 1 < 2, Box<int> S::* P = 0, class W = int> struct X":
        "int A = 1 <? 2 , Box < int > S :: * P = 0 , class W = int",
    "template<int A = 1 < 2, Box<int> P = 0, class W = int> struct X":
        "int A = 1 <? 2 , Box < int > P = 0 , class W = int",
    "template<int A = 1 < 2, class T> bool operator>(X<T> a, int b)": "int A = 1 <? 2 , class T",
    "Foo::Foo(X<Y<8 >> b, 1> >* a) : m_a(0), m_b(1 < 2)":
        "Foo :: Foo ( X < Y < 8 >> b , 1 > > * a ) : m_a ( 0 ) , m_b ( 1 <? 2 )",
    "Foo::Foo() : m_a(1 < 2), X<int>(3 > 2), m_b(sizeof(X<int>) > 4)":
        "Foo :: Foo ( ) : m_a ( 1 <? 2 ) , X < int > ( 3 >? 2 ) , m_b ( sizeof ( X < int > ) >? 4 )",
    "int f(X<Y<8 >> b, Z < W < 2> >* a, int (*c)(int) = &helper<int>)":
        "int f ( X < <> Y < 8 >> b , Z < W < 2 > > * a , int ( * c ) ( int ) = & helper < int > )",
    "int f(int a = b < c, X<d>* e = 0)": "int f ( int a = b <? c , X < d > * e = 0 )",
    "int f(int a = g<b, c>(d), int e = 4)": "int f ( int a = g < b , c > ( d ) , int e = 4 )",
    "int f(int a = static_cast<int>(b < c), X<8 >> 1>* d = new X<4>)":
        "int f ( int a = static_cast < int > ( b <? c ) , X < 8 >> 1 > * d = new X < 4 > )",
    "int f(int a = b < sizeof(X<int>), int c = b ? d < e : g > h)":
        "int f ( int a = b <? sizeof ( X < int > ) , int c = b ? d <? e : g >? h )",
    "int f(X<(1 > 2)> a[b < c], int d = typename X<int>::P(e < 3))":
        "int f ( X < ( 1 >? 2 ) > a [ b <? c ] , int d = typename X < int > :: P ( e <? 3 ) )",
    "S<(1 < 2)>::operator Box<sizeof(int)>*() const": "S < ( 1 <? 2 ) > :: operator@ ( ) const",
    "bool operator><int>(X<(1 > 2)> a, X<b << 2> c)":
        "bool operator@3e < int > ( X < ( 1 >? 2 ) > a , X < b << 2 > c )",
    "struct A : public B<1 < 2>, private C<D<int> >": "struct A : public B < 1 <? 2 > , private C < D < int > >",
    "int a : 3 < 4, b : sizeof(X<int>)": "int a : 3 <? 4 , b : sizeof ( X < int > )",
    "int a = b < c, d = e > g": "int a = b <? c , d = e >? g",
    "Y<Q<16, Z>*, typename Box<A::V < 16>::P>* const N::f() const":
        "Y < Q < 16 , Z > * , typename Box < A :: V <? 16 > :: P > * const N :: f ( ) const",
}  # fmt: skip
# Heads of functions that nothing may be told of, and others like them.
UNCLEAR = {
    "Box<4>* f(1 < 2)": True, "int f(X<int a)": True, "Q<3 - K < K, b < c>& Y<A, int>::f()": True,
    "int f(int a = K < 3, Box<3>* b = 0)": False, "Box<4>* f(int a = 1 < 2)": False,
    "\x01public: int f(X<1 < 2>* a)": False,
}  # fmt: skip
# What a function that a source adds is called, whatever else has a `(` behind it.
ADDED = {
    "Box<8 >> MyInt(1)> f(int a)": "f", "X<Box<8 >> g(1)> > f(int a)": "f", "Box<1 < 2> f(int a)": "f",
    "int f(int a = b < c, int (*g)(int) = h<int>)": "f", "int f(int (**cb)(int))": "f",
    "int f(int (* volatile cb)(int))": "f", "int f(int (S<int>::*cb)(int))": "f", "int f(S (int))": "f",
    "T (f)(int (**cb)(int))": "f", "S f(int a, S (*cb)(int)) throw(int)": "f", "f::f(S (**cb)(int))": "f",
    "f::f(S (&cb)[4])": "f", "f::f(S cb(int))": "f",
    "S (*f(int a))(int)": "f", "Box<8 >> MyInt(1)> (*f(int a))(int)": "f", "S (*f(int a))[3]": "f",
    "S (*f(int a))": "f", "S (&f(int a))": "f", "T ((f(int a)))": "f", "S (V::*f(int a))(int)": "f",
    'extern "C" S (*(*f(S (*cb)(int)))(int))(int)': "f",
}  # fmt: skip
# Heads that can be read in two ways: then both names count.
ADDED_TWICE = {"inline V::T (V::m(int a))": {"T", "m"}, "inline h(const x(int y))": {"h", "x"}}
# What the conversion gives that a head is that of, if it is.
CONVERSIONS = {
    "template<> S<sizeof(g.operator char())>::operator int()": "int", "S::operator const char*() const": "const char *",
    "(S::operator int)()": "int", "inline ((S::operator int()))": "int",
    "S::operator int __declspec(align(4))*()": "int *",
    "S::operator Box<sizeof(g.operator char())>*()": "Box < sizeof ( g . operator char ( ) ) > *",
    "S::S(int a) : n(g.operator int())": "", "int f(int a = g.operator int())": "", "int S::operator+(int a)": "",
}  # fmt: skip
# Of which function a symbol is, as in `overload_picks`, if the names ahead of each `<` tell how a list is read. The
# two differ in a last argument alone, so that a list of which nothing is told may be that of either: 0.
_LISTS = (
    "enum { b = 1, B = 9, S = 9 }; template<class T> struct Var { enum { K = 1 }; };"
    " template<int A, int C, class U = char> struct Outer {};"
    " template<int A, int C, int D, class U = char> struct More {};"
    " struct G { template<int A, int C> int B(int x); template<int A, int C> static int S(int x); };"
    " extern G g; extern G* p; template<int A, int B> int h(int x); "
)


def _of_two(taken: str, function: str = "h", more: str = "") -> str:
    lists = (f"{_BRACKETS.format(function)[:-1]}, {last}>* a" for last in (5, 6))
    if more:  # one more list ahead
        lists = (f"More<sizeof {more}<8 >> b, 1>(0), {one.partition('<')[2]}" for one in lists)
    return " ".join(f"int f({taken.replace('$', one)}) {{{at};}}" for at, one in enumerate(lists, 1))


_IN_M = "enum { b = 1 }; template<class T> struct Var { enum { K = 1 }; }; template<int A, int B> int h(int x);" \
    " template<int A, int C, int D, class U = char> struct More {}; namespace M { enum { h = 9 }; "
_OF_VALUES = (
    "enum { b = 1 }; template<class T> struct Var { template<int N> struct K { K(int); }; }; template<int A, int B>"
    " int h(int x); template<int A, int B, int C = 9> struct Outer {}; struct V { enum { h = 1 }; }; extern V v; "
)
LOOKED_UP = (
    # Neither the name of a parameter itself is seen in what it takes, nor one of a list that has ended.
    (_LISTS + _of_two("int (*h)($)"), {"?f@@YAHP6AHPAU?$Outer@$03$04D@@@Z@Z": 1, "f__FPFP12Outer<4,5,c>_i": 1}),
    (_LISTS + _of_two("int (*c)(int h), $"), {
        "?f@@YAHP6AHH@ZPAU?$Outer@$03$04D@@@Z": 1, "f__FPFi_iP12Outer<4,5,c>": 1,
    }),
    (_LISTS + _of_two("$, int h"), {"?f@@YAHPAU?$Outer@$03$04D@@H@Z": 1, "f__FP12Outer<4,5,c>i": 1}),
    (_LISTS + _of_two("int h, $", "::h"), {"?f@@YAHHPAU?$Outer@$03$04D@@@Z": 1, "f__FiP12Outer<4,5,c>": 1}),
    (_LISTS + _of_two("$", "~h"), {"?f@@YAHPAU?$Outer@$03$04D@@@Z": 1, "f__FP12Outer<4,5,c>": 1}),
    (_LISTS + _of_two("int h, $"), {"f__FiP12Outer<4,5,c>": 0}),
    (_LISTS + _of_two("int (*h)(int), $"), {"f__FPFi_iP12Outer<4,5,c>": 0}),
    # Behind a `template` stands one, whatever else has its name.
    *((_LISTS + _of_two("$", more=more), {"f__FP13More<4,4,5,c>": 1})
      for more in ("G::template S", "g.template B", "p->template B")),
    (f"{_IN_M}{_of_two('$', '::h', '::template h')} }}", {
        "?f@M@@YAHPAU?$More@$03$03$04D@@@Z": 1, "f__1MFP13More<4,4,5,c>": 1,
    }),
    # What a scope is that is no mere name is not told, nor is it left out.
    *((f"{_OF_VALUES}int f({_COMPARED.format(one)}* a) {{1;}} int f(char* a) {{2;}}", {_F_COMPARED[1]: 1})
      for one in ("decltype(v)::h", "__typeof__(v)::h", "Var<int>::h")),
)  # fmt: skip
# Heads of templates, whose own parameters hide what is around: of the list in them nothing is told.
LISTED = (
    f"template<int h> int f({_BRACKETS.format('h')}* a)", f"template<class T, T h> int f({_BRACKETS.format('h')}* a)",
    f"template<int h> int R<{_BRACKETS.format('h')} >::f(int a)",
    f"template<int h> struct R<{_BRACKETS.format('h')} > {{",
)  # fmt: skip
# Long heads. The second is said many times, with a number for its `#` and the third between, and so is what
# stands between two `@` of the last.
LONG = (
    ("int f(", "X<Y<8 >> b, 1> >* a#", ", ", ");"), ("int f(", "X<Y<8 >> b, Z < W < 2> >* a#", ", ", ");"),
    ("int f(X<", "Y<8 >> b, Z < W < 2> ", ", ", ">* a);"), ("int f(", "int a# = b<c>(d) + e < g", ", ", ");"),
    ("A::A() : ", "m#(1 < 2 && a > b)", ", ", " {}"), ("int f(int a = ", "b#", " < ", ");"),
    ("int f(X<", "b#", " < ", ">* a);"), ("template<", "int A# = 1 < 2", ", ", ", class T> struct X;"),
    ("int ", "a# = b < c", ", ", ";"), ("typedef ", "X<", "", "int@ >@ T;"),
    ("int f(", "int (**cb#)(Outer<sizeof h<8 >> b, K < 2>(0)>* a)", ", ", ");"),
    ("int f(Outer<", "sizeof h<8 >> b, Var<int>::K < 2>(0)", ", ", ">* a);"),
    ("int f(", "int h#, int (*c#)(int i#, Outer<sizeof h#<8 >> b, K < 2>(0)>* a)", ", ", ");"),
    ("int f(Outer<", "sizeof A::template B<8 >> b, Var<int>::K < 2>(0)", ", ", ">* a);"),
    ("int f(int a = ", "g<", "", "1@ >@(3));"), ("int f(int a = ", "(", "", "1 < 2@)@);"),
)  # fmt: skip
