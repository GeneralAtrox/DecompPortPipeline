"""Units and texts for `overload_plants` with pointers to members. A qualifier in one counts for a parameter of a
template, though a function that takes the pointer is no other for it. A pointer to a member function has one of its
own, and of what stands behind the function, and what it takes ahead in CodeWarrior GC 2.6 is not always there.
"""
from __future__ import annotations

from core.overload_cases import OPEN, Unit
from core.overload_loose import _FOR_SOME, _I
from core.overload_special import _of_type
from core.overload_tied import _NUMBERS, _OF_U, _ONE, _S, _Y

_FUNCTIONS = (
    f"{_S}typedef int Fn3(int*, int*, char);\ntypedef int FnV(const void*, void*);\n"
    "typedef int FnV3(const void*, void*, char);\n"
    "template<class T> struct J { typedef X<T S::*> P; typedef X<const T S::*> C; typedef T S::* M; };\n"
    "template<class T> struct L { typedef Fn F; typedef X<F S::*> P; };\n"
    "template<class T> struct K { typedef X<typename L<T>::F S::*> P; };\n"
)
_FOR_T = f"{_S}{_Y}template<class T> struct I<%s > {{ typedef int P; }};\n"
_HIDES = "struct B0 { typedef char T; };\ntemplate<class T> struct Ba : B0 { int k; };\n"


def _of_function(taken: str, msvc: str, codewarrior: str) -> Unit:
    """One that takes a pointer to a member function, or an instance for that."""
    used = "a->n" if taken.startswith(("X", "J<", "K<", "L<")) and "*" in taken[-3:] else "a != 0"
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
        f"int f(I<{given} >::P a) {{ return q((int)a)$; }}\n", ("", symbol), f"{OPEN}{_FOR_T % some}",
    )


def _of_hidden(some: str, asked: str, argument: str, symbol: str, rival: str = "float") -> Unit:
    """A member that takes what a template is for the parameter of its class, which a base may hide."""
    return Unit(
        f"template<> inline int Box<{argument} >::f({rival} x) {{ return (int)x$; }}\n",
        f"template<class T> int Box<T>::f(typename ::I< {asked} >::P a) {{ return q((int)a)$; }}\n"
        f"typedef int (Box<{argument} >::*Pf)(int);\nPf use_f() {{ return &Box<{argument} >::f; }}\n",
        ("", symbol), f"{OPEN}template<class T> struct X {{ int n; }};\n{_FOR_T % some}{_HIDES}"
        f"template<class T> struct Box : Ba<T> {{ int n; int f(typename ::I< {asked} >::P a); "
        f"inline int f({rival} x); }};\n",
    )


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
)  # fmt: skip
# As `TIED_FOR` in `overload_tied`.
MEMBER_FOR = (
    (f"{_I}{_NUMBERS}", _FOR_SOME % "Y<T[# + 1], Y<int, void (*)(char S::*)> >",
     _ONE % "Y<int[7], Y<U, void (*)(U S::*)> >", _OF_U),
    (f"{_I}{_NUMBERS}", _FOR_SOME % "Y<T[# + 1], Y<X<int T::*>, X<int S::*> > >",
     _ONE % "Y<U[7], Y<X<int S::*>, X<int V::*> > >", _OF_U),
)  # fmt: skip
