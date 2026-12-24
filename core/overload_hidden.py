"""More units for `overload_plants`: a name in them is another thing than what a declaration further out
says, as something stands ahead of that which is easily overlooked. That is what an instance of a
template has for itself, an enumerator, the class that a `struct V*` in some parameter declares, a
`typedef` in an unusual place, or a number whose parameter makes another of it. What is read of the
hidden one rules the target out. The type of its `inline` overload stays open, and so that would be
left for it.
"""
from __future__ import annotations

from core.overload_cases import Unit

_IN_M = ("?f@M@@YAHPAUV@1@@Z", "f__1MFPQ21M1V")
_IN_C_OF_M = ("?f@C@M@@QAEHPAUV@2@@Z", "f__Q21M1CFPQ21M1V")
_BOX_4 = ("?f@@YAHPAU?$Box@$03@@@Z", "f__FP6Box<4>")
_M_BOX_4 = ("?f@M@@YAHPAU?$Box@$03@@@Z", "f__1MFP6Box<4>")
_BOX = "template<int N> struct Box { int n; };\n"
_K = "struct K { int n; };\n"
# What it takes is a `float`, but as another instance says something else, the text leaves that open.
_OPEN = "template<class T> struct Id { typedef T Q; };\ntemplate<> struct Id<char> { typedef int Q; };\n"
_SIBLING = "inline int {}f(Id<float>::Q x) {{ return (int)x$; }}\n"


def _of_member(before: str, written: str = "X<char>::P* a", *symbols: str) -> Unit:
    """A member that takes `P` of an instance, which is an `int` there and a class in another."""
    own = f"int V::f({written}) {{ return f(1.5f) + q(a != 0)$; }}\n"
    header = f"{_OPEN}{before}struct V {{ int n; inline int f(float x); int f({written}); }};\n"
    return Unit(_SIBLING.format("V::"), own, symbols or ("?f@V@@QAEHPAH@Z", "f__1VFPi"), header)


def _of_tag(inside: str, symbols: tuple[str, str] = _IN_M, scope: str = "M::", is_late: bool = True) -> Unit:
    """One that takes the `V` which `inside` declares in `M`, beside the `V` of none, which
    may be declared later."""
    own = f"int {scope}f(V* a) {{ return f(1.5f) + q(a != 0)$; }}\n"
    parts = [f"namespace M {{ {inside} }}\n", "typedef float V;\n"]
    return Unit(_SIBLING.format(scope), own, symbols, _OPEN + "".join(parts if is_late else parts[::-1]))


def _of_box(written: str, header: str, symbols: tuple[str, str] = _BOX_4, scope: str = "") -> Unit:
    """One that takes the `Box` for the number 4."""
    own = f"int {scope}f({written}* a) {{ return f(1.5f) + q(a->n)$; }}\n"
    said = f"inline int f(float x); int f({written}* a);"
    if scope:
        said = f"namespace {scope[:-2]} {{ {header} {said} }}"
        header = _K
    return Unit(_SIBLING.format(scope), own, symbols, f"{_OPEN}{_BOX}{header}\n{said}\n")


def _of_less(primary: str, instance: str, written: str = "X<1>::P* a") -> Unit:
    """`P` is a class in each instance but in that for 1, whose number is compared."""
    return _of_member(f"enum {{ K = 1 }};\n{primary}\ntemplate<> {instance}\n", written)


def _of_default(parameters: str, written: str = "X<1>::P", symbols: tuple[str, str] = ("", "f__1MFPi")) -> Unit:
    """One of `M` that takes the `P` of the `X` there, an `int`, beside an `X` further out with a class of
    that name. MSVC 6.5 takes few of the defaults."""
    own = f"int M::f({written}* a) {{ return f(1.5f) + q(*a)$; }}\n"
    outer = parameters.replace(" = 1 < 2", "").replace(" = K < 2", "").replace(" = int", "").partition(" = ")[0]
    header = (
        f"{_OPEN}enum {{ K = 1 }};\ntemplate<int N> struct Y {{ int n; }};\n"
        f"template<{outer}> struct X {{ struct P {{ int n; }}; }};\n"
        f"namespace M {{ template<{parameters}> struct X {{ typedef int P; }}; inline int f(float x);"
        f" int f({written}* a); }}\n"
    )
    return Unit(_SIBLING.format("M::"), own, symbols, header)


def _of_kinds(sibling: str, target: str, header: str, *symbols: str) -> Unit:
    """Two instances of an `h`, of which there is one for types and one for numbers. The `inline` one of
    them that a declaration names is `h<4>`."""
    return Unit(f"{sibling}\n", f"{target}\n", symbols, f"{_OPEN}{header}\n")


def _of_parameter(parameters: str, *symbols: str) -> Unit:
    """One that takes what a parameter `T` of a template stands for, beside a `T` further out."""
    own = "int V::f(X<1, int>::P* a) { return f(1.5f) + q(*a)$; }\n"
    header = (
        f"{_OPEN}enum {{ K = 1, J = 1 }};\ntypedef float T;\ntemplate<{parameters}> struct X {{ typedef T P; }};\n"
        "struct V { int n; inline int f(float x); int f(X<1, int>::P* a); };\n"
    )
    return Unit(_SIBLING.format("V::"), own, symbols or ("?f@V@@QAEHPAH@Z", "f__1VFPi"), header)


def _of_name(written: str) -> Unit:
    """One of `M` that takes a `T` which is said to be an `int` there, beside a `T` further out."""
    return Unit(
        _SIBLING.format("M::"), "int M::f(T* a) { return f(1.5f) + q(*a)$; }\n", ("?f@M@@YAHPAH@Z", "f__1MFPi"),
        f"{_OPEN}enum {{ K = 1, J = 1 }};\ntypedef float T;\ntemplate<int N> struct X {{ typedef int P; }};\n"
        f"namespace M {{ typedef {written}::P T; inline int f(float x); int f(T* a); }}\n",
    )  # fmt: skip


def _of_member_pointer(default: str, compared: str, msvc: str = "?f@M@@YAHPAH@Z") -> Unit:
    """One of `M` that takes the `P` of the `X` there. The list of that has a default behind a number that is
    compared, with a list of its own in it."""
    own = "int M::f(X<1>::P* a) { return f(1.5f) + q(*a)$; }\n"
    header = (
        f"{_OPEN}enum {{ K = 1 }};\nstruct S {{ int x; }};\nnamespace N {{ struct S {{ int x; }}; }}\n"
        "template<class U> struct Box { int n; };\n"
        "template<int A, class U = int, class W = int> struct X { struct P { int n; }; };\n"
        f"namespace M {{ template<int A = {compared}, class U = {default}, class W = int> struct X"
        " { typedef int P; }; inline int f(float x); int f(X<1>::P* a); }\n"
    )
    return Unit(_SIBLING.format("M::"), own, (msvc, "f__1MFPi"), header)


def _of_friend(head: str, instance: str, msvc: str = "?f@@YAHH@Z") -> Unit:
    """A friend that a template defines, which is no template itself."""
    own = (
        f"{head} struct Holder {{ int n; friend int f(int a) {{ return f(1.5f) + q(a)$; }} }};\n"
        f"Holder<{instance}> g_h;\ntypedef int (*Pf)(int);\nPf g() {{ return &f; }}\n"
    )
    header = f"{_OPEN}enum {{ K = 1 }};\ninline int f(float x);\nint f(int a);\n"
    return Unit(_SIBLING.format("").replace("inline ", ""), own, (msvc, "f__Fi"), header)


def _of_value(declared: str) -> Unit:
    """An instance for the class `K`, beside one for the number `K` that hides it in `M`."""
    return _of_kinds(
        "namespace M { template<> int h<K>(int x) { return x$; } }",
        "namespace M { template<> int h< ::K >(Id<int>::Q a) { return h<4>(a) + q(a)$; } }",
        f"struct K {{ int n; }};\nnamespace M {{ {declared} {_H} }}", "", "h<1K>__1MFi",
    )  # fmt: skip


_X = "template<int N> struct X { struct P { int n; }; };"
_M_F = "inline int f(float x); int f(V* a);"
_C_F = f"int n; {_M_F}"
_OUTER = "template<{}> struct X {{ int n; }};\ntemplate<class T> struct Outer {{ struct P {{ int n; }}; }};"
_H = "template<class T> int h(int a); template<int N> int h(int a); template<> inline int h<4>(int x);"
_BOTH_BOXES = (
    "struct K { int n; };\nnamespace Other { template<class T> struct Box { int n; }; }\n"
    "namespace M { enum { K = 2, J = 2 }; template<int N> struct Box { int n; };"
    " inline int f(Box<4>* x); int f(Other::Box< ::K* >* a); }"
)
HIDDEN = {
    # What an instance has for itself is not told, a class neither.
    "a member of a type that an instance has from its base, and another as a class": _of_member(
        "struct Base { typedef int P; };\ntemplate<class T> struct X { struct P { int n; }; };\n"
        "template<> struct X<char> : Base { int n; };\n"
    ),
    "a member of a type that a template has from its base, and an instance as a class": _of_member(
        "struct Base { typedef int P; };\ntemplate<class T> struct X : Base { int n; };\n"
        "template<> struct X<short> { struct P { int n; }; };\n"
    ),
    # A number for a template, by a name that is a type further out.
    "one that takes an instance for an enumerator that hides a class": _of_box(
        "Box<K>", "enum { K = 4 };", _M_BOX_4, "M::"
    ),
    "one that takes an instance for an enumerator that hides a class beside it": _of_box(
        "Box<K>", f"{_K}enum E {{ J = 1 < 2, K = 3 > 2 ? 4 : 4 }};"
    ),
    "one that takes an instance for an enumerator that hides a base's type": _of_box(
        "Box<Derived::K>", "struct Base { typedef float K; };\nstruct Derived : Base { enum { K = 4 }; };"
    ),
    "one that takes an instance for a constant that hides a class": _of_box(
        "Box<K>", "const int K = 4;", _M_BOX_4, "M::"
    ),
    "one that takes an instance for a constant behind an array": _of_box(
        "Box<K>", "const int A[] = { 1, 2 }, K = 4;", _M_BOX_4, "M::"
    ),
    "one that takes an instance for a constant of a class that hides a base's type": _of_box(
        "Box<Derived::K>", "struct Base { typedef float K; };\n"
        "struct Derived : Base { static const int K = 4; };", ("", _BOX_4[1])
    ),
    "one that takes an instance for a product, which reads as a pointer": _of_box(
        "Box<K*J>", "enum { K = 2, J = 2 };"
    ),
    "one that takes an instance for a `&`, which reads as a reference": _of_box(
        "Box<K&J>", "enum { K = 6, J = 12 };"
    ),
    "one that takes an instance for a number that is cast, which reads as a function": _of_box(
        "Box<int(4)>", ""
    ),
    "one that takes an instance for an enumerator in a template with a parameter of its name": _of_box(
        "Y<3>::B", "template<int K> struct Y { struct S { enum { K = 4 }; typedef Box<K> B; };"
        " typedef typename S::B B; };"
    ),
    # An instance for a number that is compared, whose `<` closes nowhere.
    "a member of a type of an instance for `K < 2`": _of_less(_X, "struct X<K < 2> { typedef int P; };"),
    "a member of a type of an instance for `1 < 2`": _of_less(_X, "struct X<1 < 2> { typedef int P; };"),
    "a member of a type of an instance for `(K) < 2`": _of_less(
        _X, "struct X<(K) < 2> { typedef int P; };"
    ),
    "a member of a type of an instance for two that are compared": _of_less(
        _X, "struct X<1 < 2 && 3 < 4> { typedef int P; };"
    ),
    "a member of a type of an instance for `K < 2` in a namespace": _of_less(
        f"namespace N {{ {_X} }}", "struct N::X<K < 2> { typedef int P; };", "N::X<1>::P* a"
    ),
    "a member of a type of an instance for `K < 2` with a base": _of_less(
        f"struct Base {{ typedef int P; }};\n{_X}", "struct X<K < 2> : Base { int n; };"
    ),
    "a member of a typedef for an instance for `K < 2`": Unit(
        _SIBLING.format("M::"), "int M::f(Y* a) { return f(1.5f) + q(a->n)$; }\n",
        ("?f@M@@YAHPAU?$X@$00@@@Z", "f__1MFP4X<1>"),
        f"{_OPEN}enum {{ K = 1 }};\ntemplate<int N> struct X {{ int n; }};\ntypedef float Y;\n"
        "namespace M { typedef X<K < 2> Y; inline int f(float x); int f(Y* a); }\n",
    ),
    # A number that the type of its parameter makes another.
    "one that takes an instance for a 2 that is a `bool`": _of_box(
        "Flag<2>", "template<bool B> struct Flag { int n; };",
        ("?f@@YAHPAU?$Flag@$00@@@Z", "f__FP7Flag<1>"),
    ),
    "one that takes an instance for a 257 that is an `unsigned char`": _of_box(
        "Byte<257>", "template<unsigned char C> struct Byte { int n; };",
        ("?f@@YAHPAU?$Byte@$00@@@Z", "f__FP7Byte<1>"),
    ),
    "one that takes an instance for a -1 that is an `unsigned int`": _of_box(
        "Mask<-1>", "template<unsigned int U> struct Mask { int n; };", ("", "f__FP16Mask<4294967295>")
    ),
    "one that takes an instance for a -1 that is an `unsigned short`": _of_box(
        "Word<-1>", "template<unsigned short N> struct Word { int n; };",
        ("?f@@YAHPAU?$Word@$0PPPP@@@@Z", "f__FP11Word<65535>"),
    ),
    "one that takes an instance for a 257 of a type that a `typedef` names": _of_box(
        "Byte<257>", "typedef unsigned char u8;\ntemplate<u8 C> struct Byte { int n; };",
        ("?f@@YAHPAU?$Byte@$00@@@Z", "f__FP7Byte<1>"),
    ),
    "one that takes an instance for a number whose type another parameter takes": _of_box(
        "Any<unsigned char, 257>", "template<class T, T N> struct Any { int n; };",
        ("?f@@YAHPAU?$Any@E$00@@@Z", "f__FP9Any<Uc,1>"),
    ),
    # A `>>` that shifts, beside numbers that are compared: a `<` then has a partner by chance.
    "a member of a type of an instance for `8 >> K < 3 && 1 < 2`": _of_less(
        _OUTER.format("int N"), "struct Outer<X<8 >> K < 3 && 1 < 2> > { typedef int P; };",
        "Outer<X<0> >::P* a",
    ),
    "a member of a type of an instance for `8 >> K < 3, K < 2`": _of_less(
        _OUTER.format("int N, int O"), "struct Outer<X<8 >> K < 3, K < 2> > { typedef int P; };",
        "Outer<X<0, 1> >::P* a",
    ),
    "a member of a type of an instance for `8 >> K < 3` alone": _of_less(
        _X, "struct X<8 >> K < 3> { typedef int P; };", "X<0>::P* a"
    ),
    "a member of a typedef for an instance for `8 >> K < 3 && 1 < 2`": Unit(
        _SIBLING.format("M::"), "int M::f(T* a) { return f(1.5f) + q(*a)$; }\n",
        ("?f@M@@YAHPAH@Z", "f__1MFPi"),
        f"{_OPEN}enum {{ K = 1 }};\ntypedef float T;\ntemplate<int N> struct X {{ int n; }};\n"
        "template<class T> struct Outer { typedef int P; };\nnamespace M {"
        " typedef Outer<X<8 >> K < 3 && 1 < 2> >::P T; inline int f(float x); int f(T* a); }\n",
    ),
    # A number that is compared where no argument is given.
    "a member of a type of a template with `1 < 2` for a default": _of_default("int B = 1 < 2"),
    "a member of a type of a template with `K < 2` for a default": _of_default("int B = K < 2"),
    "a member of a type of a template with another default behind `1 < 2`": _of_default(
        "int A = 1 < 2, class T = int", "X<1, int>::P"
    ),
    "a member of a type of a template with another default behind `K < 2`": _of_default(
        "int A = K < 2, class T = int", "X<1, int>::P"
    ),
    "a member of a type of a template with `Y<1 < 2>` for a default": _of_default(
        "class T = Y<1 < 2> ", "X<int>::P"
    ),
    # A name that is a number for one template, and one for another template of the same name.
    "an instance for a type beside one for an enumerator that a `using` names": _of_kinds(
        "template<> int h<Derived::K>(int x) { return x$; }",
        "template<> int h<float>(Id<int>::Q a) { return h<4>(a) + q(a)$; }",
        "struct OuterBase { typedef float K; };\nstruct MidBase : OuterBase { enum { K = 4 }; };\n"
        f"struct Derived : MidBase {{ using MidBase::K; }};\n{_H}", "", "h<f>__Fi",
    ),
    "an instance for a type beside one for a product, which reads as a pointer": _of_kinds(
        "namespace M { template<> int h<K*J>(int x) { return x$; } }",
        "namespace M { template<> int h< ::K* >(Id<int>::Q a) { return h<4>(a) + q(a)$; } }",
        f"struct K {{ int n; }};\nnamespace M {{ enum {{ K = 2, J = 2 }}; {_H} }}", "", "h<P1K>__1MFi",
    ),
    "an instance for a type beside one for a `&`, which reads as a reference": _of_kinds(
        "namespace M { template<> int h<K&J>(int x) { return x$; } }",
        "namespace M { template<> int h< ::K& >(Id<int>::Q a) { return h<4>(a) + q(a)$; } }",
        f"struct K {{ int n; }};\nnamespace M {{ enum {{ K = 6, J = 12 }}; {_H} }}", "", "h<R1K>__1MFi",
    ),
    "one that takes a template's instance beside one for another template of its name": Unit(
        "int M::f(Box<K*J>* x) { return x->n$; }\n",
        "int M::f(Other::Box<Id< ::K* >::Q>* a) { Box<4> b; b.n = 1; return f(&b) + q(a->n)$; }\n",
        ("?f@M@@YAHPAU?$Box@PAUK@@@Other@@@Z", "f__1MFPQ25Other8Box<P1K>"), f"{_OPEN}{_BOTH_BOXES}\n",
    ),
    # Where both signs of a `>>` could close something, but the head can be read with a shift.
    "a parameter behind a default `1 < 8 >> 1 && 1 < 2`": _of_parameter("int B = 1 < 8 >> 1 && 1 < 2, class T = char"),
    "a parameter behind a default `K < 8 >> J && K < 2`": _of_parameter(
        "int B = K < 8 >> J && K < 2, class T = char", "", "f__1VFPi"
    ),
    "a member of a typedef for an instance for `1 < 8 >> K && K < 2`": _of_name("X<1 < 8 >> K && K < 2>"),
    "a member of a typedef for an instance for `K < 8 >> J || J < 2`": _of_name("X<K < 8 >> J || J < 2>"),
    # A list in the list behind a `template`, whose `>` has a name behind it, as the last one has.
    "a member of a template with a pointer to a member for a default": _of_member_pointer("Box<int> S::*", "1 < 2"),
    "a member of a template with a pointer to a `const` member for a default": _of_member_pointer(
        "Box<int> const S::*", "K < 2", ""
    ),
    "a member of a template with a pointer to a member of a scope for a default": _of_member_pointer(
        "Box<int> N::S::*", "1 < 2"
    ),
    # What a class defines whose head has to be read right, or which is a template.
    "a friend in a template with a default `8 >> 1`": _of_friend("template<int A = 8 >> 1, class T = int>", "4, int"),
    "a friend in a template with a default `K < 2`": _of_friend("template<int A = K < 2, class T = int>", "4, int", ""),
    "a friend in a template": _of_friend("template<class T>", "int"),
    # A number that hides a class from ahead of the function, whatever stands ahead of it in its list.
    "an instance for a class beside one for an enumerator": _of_value("enum { K = 4 };"),
    "an instance for a class beside one for an enumerator behind `(1 << 0)`": _of_value("enum { F = (1 << 0), K = 4 };"),
    "an instance for a class beside one for an enumerator behind `1 < 2`": _of_value("enum { F = 1 < 2, K = 4 };"),
    "an instance for a class beside one for an enumerator without a value": _of_value("enum { F = 3 < 2, J = 3, K };"),
    "an instance for a class beside one for a constant": _of_value("const int K = 4;"),
    "an instance for a class beside one for a constant behind `(1 < 2)`": _of_value("const int A = (1 < 2), K = 4;"),
    "an instance for a class beside one for a constant behind `1 < 2`": _of_value("const int A = 1 < 2, K = 4;"),
    # The class that a `struct V` declares in the namespace around, where none is seen.
    "one of a class that a parameter declares": _of_tag(f"int g(struct V* a); {_M_F}"),
    "one of a class that a parameter declares, where the name is a type": _of_tag(
        f"int g(struct V* a); {_M_F}", (_IN_M[0], ""), is_late=False
    ),
    "one of a class that a typedef declares": _of_tag(f"typedef struct V V2; {_M_F}"),
    "one of a class that a result declares": _of_tag(f"struct V* g(); {_M_F}"),
    "one of a class that a variable declares": _of_tag(f"extern struct V* g; {_M_F}"),
    "one of a class that the argument of a template declares": _of_tag(
        f"template<class T> struct X {{ int n; }}; int g(X<struct V>* a); {_M_F}"
    ),
    "one of a class that a function's own parameter declares": _of_tag(
        f"inline int g(struct V* a) {{ return a != 0; }} {_M_F}"
    ),
    "one of a class that a friend declares": _of_tag(f"struct C {{ int n; friend struct V; }}; {_M_F}"),
    "one of a class that a member's parameter declares": _of_tag(
        f"struct C {{ int g(struct V* a); int n; }}; {_M_F}"
    ),
    "a member of a class that another member's parameter declares": _of_tag(
        f"struct C {{ int g(struct V* a); {_C_F} }};", _IN_C_OF_M, "M::C::"
    ),
    "one of a class that an enumerator's value declares": _of_tag(f"enum {{ A = sizeof(struct V*) }}; {_M_F}"),
    "one of a class that a value in braces declares": _of_tag(
        f"static void* g[] = {{ (struct V*)0 }}; {_M_F}"
    ),
    "one of a class that a default of a template declares": _of_tag(
        f"template<class T = struct V*> struct W {{ int n; }}; {_M_F}", ("", _IN_M[1])
    ),
    "one of a class that a default in a mere declaration of a template declares": _of_tag(
        f"template<class S, int N = sizeof(struct V*)> struct W; {_M_F}", ("", _IN_M[1])
    ),
    "one of a class that a parameter of a template declares": _of_tag(
        f"template<struct V* N> struct W {{ int n; }}; {_M_F}", ("", _IN_M[1])
    ),
    "one of a class that what a function throws declares": _of_tag(f"int g() throw(struct V*); {_M_F}"),
    # A `typedef` need not stand first, and what is said ahead of the braces counts too.
    "one of a type whose `typedef` is not first": Unit(
        _SIBLING.format("M::"), "int M::f(T* a) { return f(1.5f) + q(*a)$; }\n",
        ("?f@M@@YAHPAH@Z", "f__1MFPi"),
        _OPEN + "typedef float T;\nnamespace M { int typedef T; inline int f(float x); int f(T* a); }\n",
    ),
    "one of a type whose `typedef` is behind a class": Unit(
        _SIBLING.format("M::"), "int M::f(T* a) { return f(1.5f) + q(a->n)$; }\n",
        ("?f@M@@YAHPAUS@1@@Z", ""), _OPEN + "typedef float T;\n"
        "namespace M { struct S { int n; } typedef T; inline int f(float x); int f(T* a); }\n",
    ),
    "one of a type that a `typedef` says is a `const` class": Unit(
        _SIBLING.format(""), "int f(T* a) { return f(1.5f) + q(a->n)$; }\n", ("?f@@YAHPBUS@@@Z", "f__FPC1S"),
        _OPEN + "typedef const struct S { int n; } T;\ninline int f(float x);\nint f(T* a);\n",
    ),
    "one of a type that a `typedef` says is a `const` class without a name": Unit(
        _SIBLING.format(""), "int f(T* a) { return f(1.5f) + q(a->n)$; }\n", ("?f@@YAHPBUT@@@Z", "f__FPC1T"),
        _OPEN + "typedef const struct { int n; } T;\ninline int f(float x);\nint f(T* a);\n",
    ),
}  # fmt: skip
