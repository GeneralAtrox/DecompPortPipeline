"""Units and texts for `overload_plants` with pointers to members. A qualifier in one counts for a parameter of a
template, though a function that takes the pointer is no other for it. A pointer to a member function has one of its
own, and of what stands behind the function, and what it takes ahead in CodeWarrior GC 2.6 is not always there.
"""
from __future__ import annotations

from core.cxx.overload_cases import OPEN, Unit
from core.cxx.overload_loose import _FOR_SOME, _I
from core.cxx.overload_special import _of_type
from core.cxx.overload_tied import _NUMBERS, _OF_U, _ONE, _S, _Y

_FUNCTIONS = (
    f"{_S}typedef int Fn3(int*, int*, char);\ntypedef int FnV(const void*, void*);\n"
    "typedef int FnV3(const void*, void*, char);\n"
    "template<class T> struct J { typedef X<T S::*> P; typedef X<const T S::*> C; typedef T S::* M; };\n"
    "template<class T> struct L { typedef Fn F; typedef X<F S::*> P; };\n"
    "template<class T> struct K { typedef X<typename L<T>::F S::*> P; };\n"
    "template<class T> struct D { typedef T G(int); typedef G H; typedef const G CG; typedef int GT(T);\n"
    "typedef X<G S::*> P; typedef X<H S::*> PH; typedef X<const G S::*> C; typedef X<CG S::*> CH;\n"
    "typedef X<GT S::*> PT; typedef G S::* M; };\n"
)
_HIDES = "struct B0 { typedef char T; };\ntemplate<class T> struct Ba : B0 { int k; };\n"


def _for(some: str) -> str:
    """What a template is for a type, with a parameter if that has one."""
    ahead = "class T" if "T" in some else ""
    return f"{_S}{_Y}template<{ahead}> struct I<{some} > {{ typedef int P; }};\n"


def _of_function(taken: str, msvc: str, codewarrior: str) -> Unit:
    """One that takes a pointer to a member function, or an instance for that."""
    used = "a->n" if taken.startswith(("X", "D<", "J<", "K<", "L<")) and "*" in taken[-3:] else "a != 0"
    own = [f"?f@@YAH{msvc}@Z" if msvc else "", f"f__F{codewarrior}" if codewarrior else ""]
    return _of_type(taken, used, *own, lean=_FUNCTIONS)


def _beside(rival: str, taken: str, msvc: str, codewarrior: str) -> Unit:
    """The same beside one that takes another of these."""
    unit = _of_function(taken, msvc, codewarrior)
    sibling = f"inline int f({rival}) {{ return (x != 0)$; }}\n"
    return unit._replace(sibling=sibling, lean=f"{unit.lean}int f({rival});\n")


def _of_member(some: str, given: str, is_special: bool = True) -> Unit:
    """One that takes what a template is for a type, or for all others."""
    rival, symbol = ("float", "f__Fi") if is_special else ("int", "f__Ff")
    return Unit(
        f"inline int f(Id<{rival}>::Q x) {{ return (int)x$; }}\n",
        f"int f(I<{given} >::P a) {{ return q((int)a)$; }}\n", ("", symbol), f"{OPEN}{_for(some)}",
    )


def _of_hidden(some: str, asked: str, argument: str, symbol: str, rival: str = "float") -> Unit:
    """A member that takes what a template is for the parameter of its class, which a base may hide."""
    return Unit(
        f"template<> inline int Box<{argument} >::f({rival} x) {{ return (int)x$; }}\n",
        f"template<class T> int Box<T>::f(typename ::I< {asked} >::P a) {{ return q((int)a)$; }}\n"
        f"typedef int (Box<{argument} >::*Pf)(int);\nPf use_f() {{ return &Box<{argument} >::f; }}\n",
        ("", symbol), f"{OPEN}template<class T> struct X {{ int n; }};\n{_for(some)}{_HIDES}"
        f"template<class T> struct Box : Ba<T> {{ int n; int f(typename ::I< {asked} >::P a); "
        f"inline int f({rival} x); }};\n",
    )


_TWO_LED = "Y<T, Y<int* S::*, int* const S::*> >"  # which are one type, whatever its symbols say
_OF_POINTER, _OF_CONST = ("int*", "f__7Box<Pi>Fi"), ("const int*", "f__8Box<PCi>Fi")
_OPEN_RIVAL = "Id<float>::Q"
_SAME_FN = "Id<J<Fn>::P*>::Q x"  # what takes an instance for a function without what GC 2.6 has ahead
_FN, _FN_CONST = "P8S@@AAHH@Z", "P8S@@BEHH@Z"  # of MSVC 6.5: `Fn S::*` and `int (S::*)(int) const`
_X_OF = "PAU?$X@{}@@"
MEMBER = {
    "one that takes what a template is for a `const` member and a function of it": _of_member(
        "Y<T, void (*)(T)>", "Y<const int S::*, void (*)(const int S::*)>"
    ),
    "one that takes what a template is for a `volatile` member and a function of it": _of_member(
        "Y<T, void (*)(T)>", "Y<volatile int S::*, void (*)(volatile int S::*)>"
    ),
    "one that takes what a template is not for: a member and a function of a `const` one": _of_member(
        "Y<T, void (*)(T)>", "Y<int S::*, void (*)(const int S::*)>", False
    ),
    "one that takes what a template is not for: a `const` member and a function of another": _of_member(
        "Y<T, void (*)(T)>", "Y<const int S::*, void (*)(int S::*)>", False
    ),
    "one that takes what a template is for a `const` type and a function of its member": _of_member(
        "Y<T, void (*)(T S::*)>", "Y<const int, void (*)(const int S::*)>"
    ),
    "one that takes what a template is for a type and a function of its `const` member": _of_member(
        "Y<T, void (*)(const T S::*)>", "Y<int, void (*)(const int S::*)>"
    ),
    "one that takes what a template is not for: a type and a function of its `const` member": _of_member(
        "Y<T, void (*)(T S::*)>", "Y<int, void (*)(const int S::*)>", False
    ),
    "one that takes what a template is for two members, of a pointer and a `const` one": _of_member(
        "Y<T, T>", "Y<int* S::*, int* const S::*>"
    ),
    "one that takes what a template is not for: a member and a `const` one": _of_member(
        "Y<T, T>", "Y<int S::*, const int S::*>", False
    ),
    "one that takes a pointer to a member that is a `const Fn`": _of_function(
        "const Fn S::* a", _FN, "M1SFPCvPvi_i"
    ),
    "one that takes a pointer to a member that is a `volatile Fn`": _of_function(
        "volatile Fn S::* a", _FN, "M1SFPCvPvi_i"
    ),
    "one that takes a pointer to a `const` member function": _of_function(
        "int (S::*a)(int) const", _FN_CONST, "M1SFPCvPCvi_i"
    ),
    "one that takes a pointer to a `volatile` member function": _of_function(
        "int (S::*a)(int) volatile", "P8S@@CEHH@Z", "M1SFPCvPVvi_i"
    ),
    "one that takes an instance for a member that is a `const Fn`": _of_function(
        "X<const Fn S::*>* a", _X_OF.format(_FN), "P16X<M1SCFPCvPvi_i>"
    ),
    "one that takes an instance for a member that is a `const volatile Fn`": _of_function(
        "X<const volatile Fn S::*>* a", _X_OF.format(_FN), "P17X<M1SCVFPCvPvi_i>"
    ),
    "one that takes an instance for a `const` member function": _of_function(
        "X<int (S::*)(int) const>* a", _X_OF.format(_FN_CONST), "P16X<M1SFPCvPCvi_i>"
    ),
    "one that takes an instance for a member function of two pointers more": _of_function(
        "X<FnV3 S::*>* a", _X_OF.format("P8S@@AAHPBXPAXD@Z"), "P20X<M1SFPCvPvPCvPvc_i>"
    ),
    "one that takes an instance for a member that a parameter makes a function": _of_function(
        "J<Fn>::P* a", _X_OF.format(_FN), "P10X<M1SFi_i>"
    ),
    "one that takes an instance for a member that a parameter makes a function of pointers": _of_function(
        "J<Fn3>::P* a", _X_OF.format("P8S@@AAHPAH0D@Z"), "P14X<M1SFPiPic_i>"
    ),
    "one that takes an instance for a member that a parameter makes a function as `this` is taken": _of_function(
        "J<FnV3>::P* a", _X_OF.format("P8S@@AAHPBXPAXD@Z"), "P15X<M1SFPCvPvc_i>"
    ),
    "one that takes an instance for a `const` member that a parameter makes a function": _of_function(
        "J<Fn>::C* a", _X_OF.format(_FN), "P11X<M1SCFi_i>"
    ),
    "one that takes an instance for a `const` member that a parameter makes a function of pointers": _of_function(
        "J<Fn3>::C* a", _X_OF.format("P8S@@AAHPAH0D@Z"), "P15X<M1SCFPiPic_i>"
    ),
    "one that takes a member that a parameter makes a function": _of_function("J<Fn>::M a", _FN, "M1SFi_i"),
    "one that takes an instance for a member that a class of a parameter names": _of_function(
        "K<int>::P* a", _X_OF.format(_FN), "P10X<M1SFi_i>"
    ),
    "one that takes an instance for a member function that depends on no parameter": _of_function(
        "L<int>::P* a", _X_OF.format(_FN), "P15X<M1SFPCvPvi_i>"
    ),
    "one that takes a member function beside one that takes a `const` one": _beside(
        "int (S::*x)(int) const", "Fn S::* a", _FN, "M1SFPCvPvi_i"
    ),
    "one that takes a member that is a `const Fn` beside a `const` member function": _beside(
        "int (S::*x)(int) const", "const Fn S::* a", _FN, "M1SFPCvPvi_i"
    ),
    "one that takes an instance for a `const Fn` beside one for a `const` member function": _beside(
        "X<int (S::*)(int) const>* x", "X<const Fn S::*>* a", _X_OF.format(_FN), "P16X<M1SCFPCvPvi_i>"
    ),
    "one that takes an instance for a `const Fn` beside one for `Fn`": _beside(
        "X<Fn S::*>* x", "X<const Fn S::*>* a", "", "P16X<M1SCFPCvPvi_i>"
    ),
    "one that takes an instance for a parameter that is a function beside one for this": _beside(
        "X<Fn3 S::*>* x", "J<Fn3>::P* a", "", "P14X<M1SFPiPic_i>"
    ),
    "a member of a class whose base may hide its parameter, for a member of another class": _of_hidden(
        "Y<T, Y<X<int T::*>, X<int S::*> > >", "::Y< ::S, ::Y<T, T> >", "X<int S::*>", "f__13Box<7X<M1Si>>Fi"
    ),
    "a member of a class whose base may hide its parameter, beside one that may take the same": _of_hidden(
        "Y<T, Y<X<int T::*>, X<int S::*> > >", "::Y< ::S, ::Y<T, T> >", "X<int S::*>", "f__13Box<7X<M1Si>>Fi",
        "Id<float>::Q",
    )._replace(filled=""),
    "a member of a class whose base may hide its parameter, for two instances": _of_hidden(
        "Y<T, Y<X<Y<T, int> >, X<Y<char, int> > > >", "::Y<char, ::Y<T, T> >", "X<Y<char, int> >",
        "f__17Box<10X<6Y<c,i>>>Fi"
    ),
    "a member of a class whose base may hide its parameter, for two functions": _of_hidden(
        "Y<T, Y<X<int (*)(T)>, X<int (*)(char)> > >", "::Y<char, ::Y<T, T> >", "X<int (*)(char)>",
        "f__14Box<8X<PFc_i>>Fi"
    ),
    "a member of a class whose base may hide its parameter, for two functions, the other way round": _of_hidden(
        "Y<T, Y<X<int (*)(char)>, X<int (*)(T)> > >", "::Y<char, ::Y<T, T> >", "X<int (*)(char)>",
        "f__14Box<8X<PFc_i>>Fi"
    ),
    # What a pointer to a member leads to is told of a parameter but for the qualifiers of pointers.
    "a member of a class whose base may hide its parameter, for members of a pointer and a `const` one": _of_hidden(
        _TWO_LED, "::Y< ::S, ::Y<T S::*, T S::*> >", *_OF_POINTER
    ),
    "a member of a class whose base may hide its parameter, for such members, beside another": _of_hidden(
        _TWO_LED, "::Y< ::S, ::Y<T S::*, T S::*> >", *_OF_POINTER, _OPEN_RIVAL
    )._replace(filled=""),
    "a member of a class whose base may hide its parameter, for members of arrays of these": _of_hidden(
        "Y<T, Y<int* (S::*)[3], int* const (S::*)[3]> >", "::Y< ::S, ::Y<T (S::*)[3], T (S::*)[3]> >", *_OF_POINTER
    ),
    "a member of a class whose base may hide its parameter, for members of members of these": _of_hidden(
        "Y<T, Y<int* V::* S::*, int* const V::* S::*> >", "::Y< ::S, ::Y<T V::* S::*, T V::* S::*> >", *_OF_POINTER
    ),
    "a member of a class whose base may hide its parameter, for a pointer and a member of a `const` one": _of_hidden(
        "Y<T, Y<int*, int* const S::*> >", "::Y< ::S, ::Y<T, T S::*> >", *_OF_POINTER
    ),
    "a member of a class whose base may hide its parameter, for a member of it that is `const`": _of_hidden(
        "X<int* S::*>", "::X<const T S::*>", *_OF_POINTER
    ),
    "a member of a class whose base may hide its parameter, for a `const` member, beside another": _of_hidden(
        "X<int* S::*>", "::X<const T S::*>", *_OF_POINTER, _OPEN_RIVAL
    )._replace(filled=""),
    "a member of a class whose base may hide its parameter, for a member of it that is `volatile`": _of_hidden(
        "X<int* const S::*>", "::X<volatile T S::*>", *_OF_POINTER
    ),
    "a member of a class whose base may hide its parameter, for a `const` member of a `const int*`": _of_hidden(
        "X<const int* S::*>", "::X<const T S::*>", *_OF_CONST
    ),
    "a member of a class whose base may hide its parameter, for a `const` member of it and an array": _of_hidden(
        "Y<X<const int* S::*>, T[4]>", "::Y< ::X<const T S::*>, T[4]>", *_OF_CONST
    ),
    # A function that a declarator makes has what is taken ahead, whatever its result depends on.
    "one that takes an instance for a member that a declarator makes a function": _of_function(
        "D<int>::P* a", _X_OF.format(_FN), "P15X<M1SFPCvPvi_i>"
    ),
    "one that takes an instance for a member that a declarator makes a function, by another name": _of_function(
        "D<int>::PH* a", _X_OF.format(_FN), "P15X<M1SFPCvPvi_i>"
    ),
    "one that takes an instance for a member that a declarator makes a function, by its class": _of_type(
        "E<int>::P* a", "a->n", "", "f__FP15X<M1SFPCvPvi_i>",
        lean=f"{_S}template<class T> struct E {{ typedef T G(int); typedef X<typename E<T>::G S::*> P; }};\n",
    ),
    "one that takes an instance for a `const` member that a declarator makes a function": _of_function(
        "D<int>::C* a", _X_OF.format(_FN), "P16X<M1SCFPCvPvi_i>"
    ),
    "one that takes an instance for a member that a declarator makes a function, by a `const` name": _of_function(
        "D<int>::CH* a", _X_OF.format(_FN), "P16X<M1SCFPCvPvi_i>"
    ),
    "one that takes an instance for a member that a declarator makes a function of its parameter": _of_function(
        "D<int>::PT* a", _X_OF.format(_FN), "P15X<M1SFPCvPvi_i>"
    ),
    "one that takes a member that a declarator makes a function": _of_function("D<int>::M a", _FN, "M1SFPCvPvi_i"),
    "one that takes an instance for a declarator's function beside one for a parameter": _beside(
        _SAME_FN, "D<int>::P* a", "", "P15X<M1SFPCvPvi_i>"
    ),
    "one that takes an instance for a declarator's function by another name beside one for a parameter": _beside(
        _SAME_FN, "D<int>::PH* a", "", "P15X<M1SFPCvPvi_i>"
    ),
    "one that takes an instance for a declarator's `const` function beside one for a parameter": _beside(
        _SAME_FN, "D<int>::C* a", "", "P16X<M1SCFPCvPvi_i>"
    ),
    "a template that takes an instance for a member of a pointer, beside one for a `const` one": Unit(
        "template<class T> inline int f(X<int* const S::*>* x, T b) { return x->n$; }\n",
        "template<class T> int f(X<int* S::*>* a, T b) { return q(a->n + b)$; }\n"
        "int (*use_f())(X<int* S::*>*, int) { return &f; }\n", ("?f@@YAHPAU?$X@PQS@@PAH@@H@Z", ""),
        f"{_S}template<class T> struct X {{ int n; }};\n",
    ),
    "one of C that a type declares, which takes a member of a `const` pointer": Unit(
        "int f(float x) { return (int)x$; }\n",
        "int f(int* const S::* a) { return f(1.5f) + q(a != 0)$; }\n", ("_f", "f"),
        f'{_S}typedef int F(int* const S::*);\nextern "C" F f;\nint f(float x);\n',
    ),
}  # fmt: skip


def _picks(some: str, given: str, is_special: bool) -> tuple[str, dict[str, int]]:
    """As in `overload_tied`, and either may be written with the types of functions."""
    ahead = "class T" if "T" in some else ""
    taken, others = ("i", "f") if is_special else ("f", "i")
    return (
        "struct S; struct V; typedef int Fn(int); template<class T> struct X; template<class T, class U> struct Y;"
        f" template<class T> struct I {{ typedef float P; }}; template<{ahead}> struct I<{some} > {{ typedef int P; }};"
        f" int f(I<{given} >::P a) {{1;}} int f({'float' if is_special else 'int'} a) {{2;}}",
        {f"f__F{taken}": 1, f"f__F{others}": 2},
    )


# As in `overload_picks`.
OF_MEMBER: tuple[tuple[str, dict[str, int]], ...] = (
    _picks("Y<T, void (*)(T S::*)>", "Y<const int, void (*)(const int S::*)>", True),
    _picks("Y<T, void (*)(T S::*)>", "Y<const int, void (*)(int S::*)>", False),
    _picks("Y<const T, void (*)(T S::*)>", "Y<const int, void (*)(const int S::*)>", False),
    _picks("Y<T, void (*)(const T S::*)>", "Y<int, void (*)(int S::*)>", False),
    _picks("Y<T S::*, void (*)(const T S::*)>", "Y<int S::*, void (*)(const int S::*)>", True),
    _picks("Y<T, void (*)(int* S::*)>", "Y<int, void (*)(const int* S::*)>", True),
    _picks("Y<T, void (*)(int* S::*)>", "Y<int, void (*)(int* const S::*)>", False),
    # Of a type without a parameter it minds less than its symbols tell, but of a pointer to a pointer all.
    _picks("void (*)(int S::*)", "void (*)(const int S::*)", True),
    _picks("void (*)(int* S::*)", "void (*)(const int* const S::*)", True),
    _picks("X<int* S::*>", "X<int* const S::*>", True), _picks("X<int* S::*>", "X<const int* S::*>", False),
    _picks("X<int**>", "X<int* const*>", False), _picks("X<X<int*> S::*>", "X<X<int* const> S::*>", False),
    _picks("Y<T, int* S::*>", "Y<int, int* const S::*>", False),
    _picks("Y<T, T>", "Y<int* (S::*)[3], int* const (S::*)[3]>", True),
    _picks("Y<T, T>", "Y<const int (S::*)[3], int (S::*)[3]>", False),
    # A `const Fn` and a `const` behind the function are two things, and `T` is a function with `this` too.
    _picks("Fn S::*", "const Fn S::*", False), _picks("Fn S::*", "int (S::*)(int) const", False),
    _picks("const T S::*", "const Fn S::*", True), _picks("const T S::*", "int (S::*)(int) const", False),
    _picks("T (S::*)(int)", "const Fn S::*", True), _picks("Y<T, T S::*>", "Y<Fn, Fn S::*>", False),
    _picks("Y<T, Fn S::*>", "Y<int, int (S::*)(int) const>", True),
    # MSVC 6.5 minds each qualifier there.
    ("struct S; template<class T> struct X; template<class T> struct I { typedef float P; }; template<> struct "
     "I<X<int* S::*> > { typedef int P; }; int f(I<X<int* const S::*> >::P a) {1;} int f(int a) {2;}",
     {"?f@@YAHM@Z": 1, "?f@@YAHH@Z": 2}),
)  # fmt: skip
# As in `overload_tied`. What depends on a parameter there is compared as one that does not.
ASKED_OF: tuple[tuple[str, str, bool], ...] = (
    ("Y<T, Y<X<Y<T, int> >, X<Y<char, int> > > >", "Y<char, Y<U, U> >", False),
    ("Y<T, Y<X<Y<char, int> >, X<Y<T, int> > > >", "Y<char, Y<U, U> >", False),
    ("Y<T, Y<X<int T::*>, X<int S::*> > >", "Y<S, Y<U, U> >", False),
    ("Y<T, Y<X<int S::*>, X<int T::*> > >", "Y<S, Y<U, U> >", False),
    ("Y<T, Y<X<int (*)(T)>, X<int (*)(char)> > >", "Y<char, Y<U, U> >", False),
    ("Y<T, Y<X<int (*)(char)>, X<int (*)(T)> > >", "Y<char, Y<U, U> >", False),
    ("Y<T, Y<Y<X<T>, int>, Y<X<char>, int> > >", "Y<char, Y<U, U> >", False),
    ("Y<X<Y<T, int> >, X<Y<char, int> > >", "Y<U, U>", False),
    ("Y<T, Y<X<Y<T, int> >, X<Y<char, char> > > >", "Y<char, Y<U, U> >", True),
    ("Y<T, Y<X<int T::*>, X<int V::*> > >", "Y<S, Y<U, U> >", True),
    ("Y<T, Y<X<int (*)(T)>, X<char (*)(char)> > >", "Y<char, Y<U, U> >", True),
    ("Y<X<const int>, X<int> >", "Y<U, U>", True),
    ("Y<int* const, int* const>", "Y<const U, U>", False),
    ("Y<int* S::*, int* const S::*>", "Y<U, U>", False), ("Y<int S::*, const int S::*>", "Y<U, U>", True),
    # `W` is told by what `U` is in the specialization and in what is asked for, whichever of them comes first.
    ("Y<T, Y<Y<X<int>, T>, X<const int> > >", "Y<U, Y<Y<U, X<W> >, X<W> > >", True),
    ("Y<T, Y<Y<T, X<int> >, X<const int> > >", "Y<U, Y<Y<X<W>, U>, X<W> > >", True),
    ("Y<T, Y<Y<X<int>, T>, X<int> > >", "Y<U, Y<Y<U, X<W> >, X<W> > >", False),
    ("Y<T, Y<Y<T, X<int> >, X<int> > >", "Y<U, Y<Y<X<W>, U>, X<W> > >", False),
    ("Y<T, Y<T, Y<S, S> > >", "Y<U, Y<Y<S, W>, U> >", False),
    # What a function takes that is a pointer to a member of `U`.
    ("Y<const int, void (*)(int S::*)>", "Y<U, void (*)(U S::*)>", False),
    ("Y<const int, void (*)(const int S::*)>", "Y<U, void (*)(U S::*)>", False),
    ("Y<int* const, void (*)(int* S::*)>", "Y<U, void (*)(U S::*)>", False),
    ("Y<int, void (*)(const int S::*)>", "Y<U, void (*)(const U S::*)>", False),
    ("Y<T, void (*)(T S::*)>", "Y<U, void (*)(U S::*)>", False),
    ("Y<T, void (*)(T)>", "Y<U S::*, void (*)(U S::*)>", False),
    ("Y<int, void (*)(char S::*)>", "Y<U, void (*)(U S::*)>", True),
    ("Y<int, void (*)(int V::*)>", "Y<U, void (*)(U S::*)>", True),
    # What a pointer to a member of `U`, or of a `const U`, leads to. In what depends on a parameter all counts.
    ("Y<int* S::*, int* const S::*>", "Y<U S::*, U S::*>", False),
    ("Y<int*, int* const S::*>", "Y<U, U S::*>", False), ("Y<int* const, int* S::*>", "Y<U, U S::*>", False),
    ("Y<int*, char* const S::*>", "Y<U, U S::*>", True), ("Y<int, const int S::*>", "Y<U, U S::*>", True),
    ("Y<int*, const int* S::*>", "Y<U, U S::*>", True), ("Y<T, Y<T, T S::*> >", "Y<U, Y<U, const U S::*> >", False),
    ("Y<T, Y<int*, T S::*> >", "Y<int* const, Y<U, U S::*> >", True),
    ("Y<T, T>", "Y<Y<U, X<U S::*> >, Y<int*, X<int* const S::*> > >", False),
    ("Y<Y<T, T>, Y<int*, int* const> >", "Y<Y<X<U S::*>, X<W S::*> >, Y<U, W> >", False),
    ("Y<Y<T, T>, Y<int*, char*> >", "Y<Y<X<U S::*>, X<W S::*> >, Y<U, W> >", True),
    ("X<int* S::*>", "X<const U S::*>", False), ("X<int V::* S::*>", "X<const volatile U S::*>", False),
    ("X<int S::*>", "X<const U S::*>", True),
    ("Y<T, int* S::*>", "Y<int, const U S::*>", True),
    ("Y<X<const int* S::*>, T[4]>", "Y<X<const U S::*>, U[4]>", False),
    # A qualifier of an array of arrays is that of what these hold.
    ("X<int* const (S::*)[3][3]>", "X<int* (S::*)[3][3]>", False),
    ("Y<int S::* const, int S::* const volatile[3][3]>", "Y<U, volatile U[3][3]>", False),
    # And of a parameter and a `const` one that are one type it isn't told which qualifiers it has.
    ("Y<Y<T, T>, int* const>", "Y<Y<const U, U>, U>", False), ("Y<Y<T, T>, X<int*> >", "Y<Y<const U, U>, X<U> >", True),
)  # fmt: skip
# As `TIED_FOR` in `overload_tied`.
MEMBER_FOR = (
    (f"{_I}{_NUMBERS}", _FOR_SOME % "Y<T[# + 1], Y<int, void (*)(char S::*)> >",
     _ONE % "Y<int[7], Y<U, void (*)(U S::*)> >", _OF_U),
    (f"{_I}{_NUMBERS}", _FOR_SOME % "Y<T[# + 1], Y<X<int T::*>, X<int S::*> > >",
     _ONE % "Y<U[7], Y<X<int S::*>, X<int V::*> > >", _OF_U),
    (f"{_I}{_NUMBERS}", _FOR_SOME % "Y<T[# + 1], Y<int* S::*, char* const S::*> >",
     _ONE % "Y<int[7], Y<U S::*, U S::*> >", _OF_U),
    (f"{_I}{_NUMBERS}", _FOR_SOME % "Y<T[# + 1], X<int S::*> >", _ONE % "Y<int[7], X<const U S::*> >", _OF_U),
)  # fmt: skip
