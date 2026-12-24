"""Helpers of a source that its compiler puts into the function, for `inline_plants`: those that no
other file can see, which a policy may allow, and those that others could, however they are written.
What each is was asked of MSVC 6.5 and CodeWarrior GC 2.6: the class of its symbol where it is not
put in.
"""
from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import NamedTuple

MSVC, GC = "MSVC 6.5", "GC 2.6"
MORE = {MSVC: ("/Ob2",), GC: ("-inline", "auto")}  # what puts a helper in that does not ask for it
INCLUDE = '#include "lean_context.h"\n'
KNOWN = "extern int q(int);\n"
_USE = "int f(int a) { return h(a) * 3 + q(a); }\n"
BODY = "{ return x ^ 5; }"
_F = MappingProxyType({MSVC: "f", GC: "f"})
_CONSTRUCTOR = MappingProxyType({MSVC: r"\?0Foo", GC: "__ct"})


class Helper(NamedTuple):
    """`own` is the source behind a header `lean`. `leaves` names the compilers that keep a copy in
    the object, which `object_audit` then refuses too, whatever the text says."""

    own: str
    lean: str = KNOWN
    is_local: bool = False  # no other file can see it, so it may be allowed
    leaves: tuple[str, ...] = ()
    compilers: tuple[str, ...] = (MSVC, GC)
    needs_more: bool = False
    function: Mapping[str, str] = _F  # as `symbol_of` finds it

    @property
    def source(self) -> str:
        return INCLUDE + self.own


_CLASS = f"{KNOWN}struct V {{ int n; int m(int x); }};\n"
_SWAP = (
    f"{KNOWN}template<class T, class C> inline void order(T* a, T* b, C c)"
    " { if (c(*b, *a)) { T t = *a; *a = *b; *b = t; } }\n"
)
_CMP = "struct Cmp { bool operator()(int x, int y) const { return x < y; } };"
_ORDERS = "order(a, a + 1, Cmp()); return q(*a); }\n"
_TESTED = (
    "int f(int a) { int n = 0; if (h(a) != 0) { n = q(a) * 3; } else if (n || h(n) > 2) { n = 1; }"
    " while (h(n) < 9) { n += q(n); } for (; n < 5; n += h(n)) { n += q(1); }"
    " switch (h(n)) { case 1: { n = 2; } } return n; }\n"
)
_HIDDEN = f"static inline char h(char x) {BODY}\n"  # an overload that is what the other is not
_USE_MEMBER, _USE_INSTANCE = _USE.replace("h(a)", "W::h(a)"), _USE.replace("h(a)", "h<int>(a)")
_TEMPLATE = f"{KNOWN}template<class T> T h(T x);\n"
_PLUS = "inline int operator+(S a, int x)"
_GIVES_S = f"{KNOWN}struct S {{ int n; }};\n"
_S_BODY = "{ S s; s.n = x ^ 5; return s; }"
_ENUM, _OF_ENUM = "enum E { Z = 5 } h(int x)", "{ return (E)(x ^ Z); }"
# Classes with two members, for what gives a pointer to one of them.
_CLASSES = (
    f"{_GIVES_S}struct C {{ S a, b; }};\nnamespace N {{ struct C {{ S a, b; }}; }}\n"
    "template<class T> struct D { S a, b; };\n"
    "struct A { template<class U> struct B { S a, b; }; };\n"
)
_MEMBER_TEMPLATE = f"{KNOWN}struct A {{ template<class U> struct B {{ typedef int Type; int n; }}; }};\n"


def _to_member(declared: str, given: str, *, is_instance: bool = False) -> Helper:
    """One that a declaration, with its whole declarator in parentheses, lets others see."""
    body = f"{given}::* h(int x) {{ return x ? &{given}::a : &{given}::b; }}"
    called = "h<int>" if is_instance else "h"
    own = (
        f"template<> inline S {declared};\nstatic inline S {body}\n" if is_instance
        else f'namespace {{ extern "C" {{ S {declared}; }} inline S {body} }}\n'
    )  # fmt: skip
    return Helper(
        f"{own}int f(int a) {{ {given} c; c.a.n = a; c.b.n = a; return (c.*{called}(a)).n * 3 + q(a); }}\n",
        _CLASSES + f"template<class T> S {given}::* h(T x);\n" * is_instance, compilers=(MSVC,),
    )


STATIC_INLINE = Helper(f"static inline int h(int x) {BODY}\n{_USE}", is_local=True)
HELPERS = {
    "a `static inline` helper": STATIC_INLINE,
    "an inline helper in a namespace without a name": Helper(
        f"namespace {{ inline int h(int x) {BODY} }}\n{_USE}", is_local=True
    ),
    "a `static inline` helper in the conditions of the function": Helper(
        f"static inline int h(int x) {BODY}\n{_TESTED}", is_local=True
    ),
    "an `inline` helper that others could see, in conditions": Helper(
        f"{_HIDDEN}inline int h(int x) {BODY}\n{_TESTED}"
    ),
    "one whose head stands between pragmas that open and close an `if`": Helper(
        f"{_HIDDEN}#pragma region if (\ninline int h(int x)\n#pragma endregion )\n{BODY}\n{_USE}"
    ),
    "one behind a pragma that says `static`": Helper(
        f"{_HIDDEN}#pragma region static\ninline int h(int x) {BODY}\n{_USE}"
    ),
    "one with digraphs for its braces": Helper(
        f"{_HIDDEN}inline int h(int x) <% return x ^ 5; %>\n{_USE}", compilers=(GC,)
    ),
    # MSVC 6 writes out every member of a class inside a function, even where it puts it in.
    "a static member of a class inside the function": Helper(
        f"int f(int a) {{ struct H {{ static int h(int x) {BODY} }};"
        " return H::h(a) * 3 + q(a); }\n",
        is_local=True, leaves=(MSVC,), needs_more=True,
    ),
    # CodeWarrior keeps a dead copy of it, where MSVC 6 keeps none.
    "a plain `static` helper that is put in unasked": Helper(
        f"static int h(int x) {BODY}\n{_USE}", is_local=True, leaves=(GC,), needs_more=True
    ),
    "an `inline` helper that others could see": Helper(f"inline int h(int x) {BODY}\n{_USE}"),
    "a template of the source": Helper(f"template<class T> inline T h(T x) {BODY}\n{_USE}"),
    "a member of a header's class": Helper(
        "inline int V::m(int x) { return x ^ n; }\n"
        "int f(V* v, int a) { return v->m(a) * 3 + q(a); }\n", _CLASS,
    ),
    "a member of a class of the source": Helper(
        f"struct W {{ static int h(int x) {BODY} }};\n{_USE.replace('h(a)', 'W::h(a)')}"
    ),
    "an `operator()` that the source calls itself": Helper(
        f"struct Cmp {{ int operator()(int x) const {BODY} }};\n{_USE.replace('h(a)', 'Cmp()(a)')}",
        _SWAP,
    ),
    "an `inline` helper with its name in parentheses": Helper(
        f"{_HIDDEN}inline int (h)(int x) {BODY}\n{_USE}"
    ),
    "an instance of a header's template that is written out": Helper(
        f"{_HIDDEN}template<> inline int h<int>(int x) {BODY}\n{_USE_INSTANCE}", _TEMPLATE
    ),
    "a `static` instance of a header's template": Helper(
        f"template<> static inline int h<int>(int x) {BODY}\n{_USE_INSTANCE}", _TEMPLATE,
        compilers=(GC,),
    ),
    "a `static` template of the source": Helper(
        f"template<class T> static inline T h(T x) {BODY}\n{_USE}", compilers=(MSVC,)
    ),
    "a member of a class with `novtable`": Helper(
        f"struct __declspec(novtable) W {{ static int h(int x) {BODY} }};\n{_USE_MEMBER}",
        compilers=(MSVC,),
    ),
    "a member of a class with `dllexport`": Helper(
        f"struct __declspec(dllexport) W {{ static inline int h(int x) {BODY} }};\n{_USE_MEMBER}",
        compilers=(GC,),
    ),
    "a `static` friend, defined in a class": Helper(
        f"struct W {{ friend static int h(int x) {BODY} }};\n{_USE}", compilers=(MSVC,)
    ),
    "a friend, defined in a namespace without a name": Helper(
        f"namespace {{ struct W {{ friend inline int h(int x) {BODY} }}; int h(int x); }}\n{_USE}"
    ),
    "one that is `extern \"C\"` in a namespace without a name": Helper(
        f'namespace {{ extern "C" inline int h(int x) {BODY} }}\n{_USE}'
    ),
    "one that is `extern \"C\"` ahead of the `enum` that it gives": Helper(
        f'namespace {{ extern "C" inline {_ENUM} {_OF_ENUM} }}\n{_USE}'
    ),
    "one that is `extern \"C\"` ahead of the `struct` that it gives": Helper(
        'namespace { extern "C" struct S : B { int n; } inline h(int x) { S s; s.n = x ^ 5; return s; } }\n'
        f"{_USE.replace('h(a)', 'h(a).n')}", f"{KNOWN}struct B {{}};\n", compilers=(MSVC,),
    ),
    "one that is declared in an `extern \"C\" {` first": Helper(
        f'namespace {{ extern "C" {{ int h(int x); }} inline int h(int x) {BODY} }}\n{_USE}',
        compilers=(MSVC,),
    ),
    "a `static` instance of a template that is declared as one first": Helper(
        f"template<> inline int h<int>(int x);\nstatic inline int h<int>(int x) {BODY}\n{_USE_INSTANCE}",
        _TEMPLATE, compilers=(MSVC,),
    ),
    "a `static` instance that a header declares as one": Helper(
        f"static inline int h<int>(int x) {BODY}\n{_USE_INSTANCE}",
        f"{_TEMPLATE}template<> inline int h<int>(int x);\n", compilers=(MSVC,),
    ),
    "a `static` instance that is declared as one first, without its arguments": Helper(
        f"template<> inline int h(int x);\nstatic inline int h(int x) {BODY}\n{_USE_INSTANCE}",
        _TEMPLATE, compilers=(MSVC,),
    ),
    "a `static` instance that is declared as one between the lines of an `#if`": Helper(
        f"template<\n#if 1\n#endif\n> inline int h(int x);\nstatic inline int h(int x) {BODY}\n"
        f"{_USE_INSTANCE}", _TEMPLATE, compilers=(MSVC,),
    ),
    "a `static` operator that is declared as an instance first": Helper(
        f"template<> {_PLUS};\nstatic {_PLUS} {{ return a.n ^ x; }}\n"
        "int f(int a) { S s; s.n = a; return (s + a) * 3 + q(a); }\n",
        f"{KNOWN}struct S {{ int n; }};\ntemplate<class T> int operator+(T a, int x);\n",
        compilers=(MSVC,),
    ),
    "one that a typedef declares as `extern \"C\"`, in many parentheses": Helper(
        f'namespace {{ typedef int F(int); extern "C" {{ F ((h)); }} inline int h(int x) {BODY} }}\n{_USE}',
        compilers=(MSVC,),
    ),
    "one that is declared as `extern \"C\"` in many parentheses": Helper(
        f'namespace {{ extern "C" {{ S ((h(int x))); }} inline S h(int x) {_S_BODY} }}\n'
        f"{_USE.replace('h(a)', 'h(a).n')}", _GIVES_S, compilers=(MSVC,),
    ),
    "a `static` instance that is declared as one in many parentheses": Helper(
        f"template<> inline S ((h<int>(int x)));\nstatic inline S h(int x) {_S_BODY}\n"
        f"{_USE_INSTANCE.replace('(a) *', '(a).n *')}", f"{_GIVES_S}template<class T> S h(T x);\n",
        compilers=(MSVC,),
    ),
    "a `static` instance that is declared as one behind a `*` in parentheses": Helper(
        "template<> inline S (*(h(int x)));\nstatic inline S* h(int x) { return (S*)(x ^ 5); }\n"
        f"{_USE_INSTANCE.replace('h<int>', '(int)h<int>')}", f"{_GIVES_S}template<class T> S* h(T x);\n",
        compilers=(MSVC,),
    ),
    "a `static` instance that is declared as one behind a `C::*` in parentheses": _to_member(
        "(C::*h<int>(int x))", "C", is_instance=True
    ),
    "one that is declared as `extern \"C\"` behind a `C::*` in parentheses": _to_member(
        "(C::*h(int x))", "C"
    ),
    "the same behind a `::N::C::*`": _to_member("(::N::C::*h(int x))", "N::C"),
    "the same behind a `D<int>::*`": _to_member("(D<int>::*((h))(int x))", "D<int>"),
    "the same behind a member template's `::*`": _to_member(
        "(A::template B<int>::*h(int x))", "A::B<int>"
    ),
    "one that is declared as `extern \"C\"` in parentheses, behind a member template's type": Helper(
        f'namespace {{ extern "C" {{ A::template B<int>::Type (h(int x)); }} inline int h(int x) {BODY} }}\n'
        f"{_USE}", _MEMBER_TEMPLATE, compilers=(MSVC,),
    ),
    "a `static` instance that is declared as one in parentheses, behind a member template": Helper(
        "template<> inline A::template B<int> (h<int>(int x));\n"
        "static inline A::B<int> h(int x) { A::B<int> b; b.n = x ^ 5; return b; }\n"
        f"{_USE_INSTANCE.replace('(a) *', '(a).n *')}",
        f"{_MEMBER_TEMPLATE}template<class T> A::B<int> h(T x);\n", compilers=(MSVC,),
    ),
    "a helper with the name of a parameter that points to a member": Helper(
        f'namespace {{ extern "C" int g(int S::*h); inline int h(int x) {BODY} }}\n{_USE}', _GIVES_S,
        is_local=True,
    ),
    "a `static inline` helper beside a header's template that takes a member template": Helper(
        STATIC_INLINE.own, f"{KNOWN}struct A {{ template<class U> struct B {{}}; }};\n"
        "template<class T> int h(typename A::template B<T>* p);\n", is_local=True,
    ),
    "a `static inline` helper that takes a member template": Helper(
        "static inline int h(A::template B<int>* x) { return x->n ^ 5; }\n"
        "int f(A::B<int>* a) { return h(a) * 3 + q(1); }\n",
        f"{KNOWN}struct A {{ template<class U> struct B {{ int n; }}; }};\n", is_local=True,
    ),
    "a `static inline` helper with the name of a parameter of a header's instance": Helper(
        STATIC_INLINE.own, f"{KNOWN}template<class T> void swap(T& a, T& b);\n"
        "template<> inline void swap(int& a, int& h);\n", is_local=True,
    ),
    "a helper with the name of a parameter of an `extern \"C\"` function": Helper(
        f'namespace {{ extern "C" int g(int h); inline int h(int x) {BODY} }}\n{_USE}', is_local=True
    ),
    "one with an `enum` in the parentheses of its head": Helper(
        f"inline int h(int x, int y = sizeof(enum {{ A }})) {{ return x ^ y; }}\n{_USE}", compilers=(GC,)
    ),
    "a `static inline` helper that gives an `enum` of its own": Helper(
        f"static inline {_ENUM} {_OF_ENUM}\n{_USE}", is_local=True
    ),
    "a `static inline` overload of a function that others can see": Helper(
        f"static inline int f(char x) {BODY}\nint f(int a) {{ return f((char)a) * 3 + q(a); }}\n",
        is_local=True,
    ),
    "one in a namespace without a name in `extern \"C\"`": Helper(
        f'extern "C" {{ namespace {{ inline int h(int x) {BODY} }} }}\n{_USE}'
    ),
    "one of the global scope, defined in a namespace without a name": Helper(
        f"namespace {{ inline int ::h(int x) {BODY} }}\n{_USE}", f"{KNOWN}int h(int x);\n",
        compilers=(GC,),
    ),
    "a `static inline` helper that a constructor's list calls": Helper(
        f"static inline int h(int x) {BODY}\nFoo::Foo(int a) : n(h(a) * 3) {{ n += q(a * 3) * 3; }}\n",
        f"{KNOWN}struct Foo {{ int n; Foo(int a); }};\n", is_local=True, function=_CONSTRUCTOR,
    ),
    "a `static inline` helper with its name in parentheses": Helper(
        f"static inline int (h)(int x) {BODY}\n{_USE}", is_local=True
    ),
    "a member of a class in a namespace without a name": Helper(
        f"namespace {{ struct W {{ static int h(int x) {BODY} }}; }}\n{_USE_MEMBER}", is_local=True
    ),
    "a comparator that is called besides": Helper(
        f"{_CMP}\nint f(int* a) {{ a[2] = Cmp()(a[3], a[4]); {_ORDERS}", _SWAP
    ),
}  # fmt: skip
# A word of a later C++, or of another compiler, may be the name of a function.
HELPERS |= {
    f"one that is called `{word}`": Helper(
        f"inline int {word}(int x) {BODY}\n{_USE.replace('h(a)', f'{word}(a)')}"
    )
    for word in ("decltype", "typeof", "alignas", "noexcept", "final")
}
HELPERS |= {
    f"one that is called `final`, a friend of a `{tag}` that has a base and no name": Helper(
        f"struct V {{}};\n{tag} : V {{ friend inline int final(int x) {BODY} }};\n{_USE.replace('h(a)', 'final(a)')}"
    )
    for tag in ("struct", "class")
}
HELPERS["one that is called `alignas`, behind the `struct` that it gives"] = Helper(
    f"inline struct S alignas(int x) {_S_BODY}\n{_USE.replace('h(a)', 'alignas(a).n')}", _GIVES_S
)
CONTROLS = {
    "one that gives a `__typeof__`": Helper(
        "__typeof__(q(0)) f(int a) { return q(a) * 3; }\n", compilers=(GC,)
    ),
    "classes with two `__declspec` and for a `sizeof`": Helper(
        "template<> struct X<sizeof(int)> { int n; };\n"
        "struct __declspec(novtable) __declspec(novtable) Z { int n; };\nint f(int a) { return q(a) * 3; }\n",
        f"{KNOWN}template<int N> struct X {{}};\n", compilers=(MSVC,),
    ),
    "a helper of the header": Helper(_USE, f"{KNOWN}static inline int h(int x) {BODY}\n"),
    "a header's class with its member": Helper(
        "int f(V* v, int a) { return v->m(a) * 3 + q(a); }\n",
        f"{_CLASS}inline int V::m(int x) {{ return x ^ n; }}\n",
    ),
    "a comparator for a header's template": Helper(f"{_CMP}\nint f(int* a) {{ {_ORDERS}", _SWAP),
    "a comparator inside the function": Helper(  # MSVC 6 takes no such class for a template
        f"int f(int* a) {{ {_CMP} {_ORDERS}", _SWAP, compilers=(GC,)
    ),
    "a static variable of the function": Helper(  # the game of a wave holds only zeros
        "int f(int a) { static int n; n += a; return q(n); }\n"
    ),
    "a parameter that points to a function, and values that are calls": Helper(
        "int f(int (*done)(int)) { int t[2][2] = { { q(1), 2 }, { done(3), 4 } };"
        " return t[0][0] + q(t[1][0]); }\n"
    ),
    "a parameter that points to a pointer to a function": Helper(
        "int f(int (**done)(int)) { return (**done)(3) * 3 + q(1); }\n"
    ),
    "a constructor that takes a function which gives a class": Helper(
        "Foo::Foo(S (*done)(int)) : n(0) { n += q(done(n).n * 3) * 3; }\n",
        f"{_GIVES_S}struct Foo {{ int n; Foo(S (*done)(int)); }};\n", function=_CONSTRUCTOR,
    ),
    "a function that gives a pointer to one which gives a class": Helper(
        "S (*f(int a))(int) { q(a * 3); return 0; }\n", _GIVES_S
    ),
    "a function that gives a pointer to an array of a class": Helper(
        "S (*f(int a))[3] { q(a * 3); return 0; }\n", _GIVES_S
    ),
    "a result with a number that is shifted, a `MyInt(1)` that is no function": Helper(
        "Box<8 >> MyInt(1)> f(int a) { Box<4> b; b.n = q(a) * 3; return b; }\n",
        f"{KNOWN}typedef int MyInt;\ntemplate<int N> struct Box {{ int n; }};\nBox<4> f(int a);\n",
    ),
}
