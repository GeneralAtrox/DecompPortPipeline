"""More units for `overload_plants`: a name in them is another thing than what a declaration further out
says, as something stands ahead of that which is easily overlooked. That is what an instance of a
template has for itself, an enumerator, the class that a `struct V*` in some parameter declares, or a
`typedef` in an unusual place. What is read of the hidden one rules the target out. The type of its
`inline` overload stays open, and so that would be left for it.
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


_X = "template<int N> struct X { struct P { int n; }; };"
_M_F = "inline int f(float x); int f(V* a);"
_C_F = f"int n; {_M_F}"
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
