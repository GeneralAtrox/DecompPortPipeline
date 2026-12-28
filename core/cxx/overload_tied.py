"""Units and texts for `overload_plants` in which one parameter of a template stands at several places. CodeWarrior GC
2.6 takes `J<T, V>` in a `J` for that class itself, but not `J<V, T>`. A pointer to a member of a `T` depends on that.
And one parameter is one type, in a specialization and in what is asked for. Then headers of which each specialization
is told from what is asked for by that alone.
"""
from __future__ import annotations

from core.cxx.overload_bound import _of_box
from core.cxx.overload_cases import OPEN, Unit
from core.cxx.overload_loose import _FOR_SOME, _I, _RI, _RI_MSVC
from core.cxx.overload_special import _of_type

_CRI = "f__FP6X<CRi>"
_J = "template<class T, class V> struct J {{ typedef int& U; {} }};\n"
_OUTER = "template<class A> struct Outer {{ typedef int& OU; struct In {{ typedef int& U; {} }}; }};\n"
_S = "struct S { int m; };\nstruct V { int m; };\n"
_Y = (
    "template<class T, class U> struct Y { int n; };\ntemplate<int N> struct Z { int n; };\n"
    "template<class T> struct I { typedef float P; };\n"
)
_TWICE = f"{_Y}template<class T> struct I<Y<T, T> > {{ typedef int P; }};\n"
_MEMBER = f"{_S}template<class T> struct L {{ typedef int& U; }};\n"


def _of_own(says: str, symbol: str, lean: str = _J, taken: str = "J<int&, char>::P* a") -> Unit:
    """One that takes what a class template has for a type in itself."""
    return _of_type(taken, "a->n", "", symbol, lean=lean.format(says))


TIED = {
    "one that takes an instance for a reference of its class for the other arguments": _of_own(
        "typedef X<const typename J<V, T>::U> P;", _CRI
    ),
    "one that takes an instance for a reference of its class for the other arguments by a name": _of_own(
        "typedef J<V, T> K; typedef X<const typename K::U> P;", _CRI
    ),
    "one that takes an instance for a reference of its class for one of them twice": _of_own(
        "typedef X<const typename J<T, T>::U> P;", _CRI
    ),
    "one that takes an instance for a reference of its class for a `const` one": _of_own(
        "typedef X<const typename J<const T, V>::U> P;", _CRI
    ),
    "one that takes an instance for a reference of its class for its own arguments": _of_own(
        "typedef X<const typename J<T, V>::U> P;", _RI
    ),
    "one that takes an instance for a reference of its class for no arguments": _of_own(
        "typedef X<const typename J::U> P;", _RI
    ),
    "one that takes an instance for a reference of the class around, for its own arguments": _of_own(
        "typedef X<const typename Outer<A>::OU> P;", _CRI, _OUTER, "Outer<int>::In::P* a"
    ),
    "one that takes an instance for a reference of the class around": _of_own(
        "typedef X<const typename Outer::OU> P;", _RI, _OUTER, "Outer<int>::In::P* a"
    ),
    "one that takes an instance for a reference that depends on the class of a member": _of_type(
        "J<S>::P* a", "a->n", "", _CRI,
        lean=f"{_MEMBER}template<class T> struct J {{ typedef X<const typename L<int T::*>::U> P; }};\n",
    ),
    "one that takes an instance for a reference that depends on the type of a member": _of_type(
        "J<int>::P* a", "a->n", "", _CRI,
        lean=f"{_MEMBER}template<class T> struct J {{ typedef X<const typename L<T S::*>::U> P; }};\n",
    ),
    "one that takes an instance for a reference that depends on no member": _of_type(
        "J<int>::P* a", "a->n", _RI_MSVC, _RI,
        lean=f"{_MEMBER}template<class T> struct J {{ typedef X<const typename L<int S::*>::U> P; }};\n",
    ),
    "one that takes what a template is for a member and an array, of another length": _of_type(
        "I<Y<int S::*, int[5]> >::P a", "a", "", "f__Fi",
        lean=f"{_S}{_Y}template<class T> struct I<Y<int T::*, const int[4]> > {{ typedef int P; }};\n",
    ),
    "one that takes a pointer to a pointer to a member": _of_type(
        "int S::** a", "a != 0", "?f@@YAHPAPQS@@H@Z", "f__FPM1Si", lean=_S
    ),
    "one that takes a pointer to a `const` function of a class": _of_type(
        "int (S::*a)(int) const", "a != 0", "?f@@YAHP8S@@BEHH@Z@Z", "f__FM1SFPCvPCvi_i", lean=_S
    ),
    "one that takes what a template is for all but one type twice": Unit(
        "int f(Id<int>::Q x) { return (int)x$; }\n", "int f(I<Y<int, char> >::P a) { return q((int)a)$; }\n",
        ("", "f__Ff"), f"{OPEN}{_TWICE}",
    ),
    "a member beside one that takes what a template is for all but one type twice": _of_box(
        "I<Y<int, char> >::P x", "Id<int>::Q a", "int", "", "f__6Box<i>Fi", lean=_TWICE
    ),
    "a member beside one that takes what a template is for all but one number twice": _of_box(
        "I<Y<Z<3>, Z<5> > >::P x", "Id<int>::Q a", "int", "", "f__6Box<i>Fi",
        lean=f"{_Y}template<int N> struct I<Y<Z<N>, Z<N> > > {{ typedef int P; }};\n",
    ),
}  # fmt: skip


def _picks(some: str, asked: str, is_special: bool, more: str = "") -> tuple[str, dict[str, int]]:
    """A function that takes what a template is for a type, beside those for what it is and what it is not."""
    ahead = "class T" if "T" in some else "int N"
    taken, others = ("i", "f") if is_special else ("f", "i")
    return (
        "struct S; struct V; template<class T, class U> struct Y; template<int N> struct Z; template<class T> struct I"
        f" {{ typedef float P; }}; template<{ahead}> struct I<{some} > {{ typedef int P; }}; {more}"
        f" int f(I<{asked} >::P a) {{1;}} int f({'float' if is_special else 'int'} a) {{2;}}",
        {f"f__F{taken}": 1, f"f__F{others}": 2},
    )


# As in `overload_picks`.
OF_TIED: tuple[tuple[str, dict[str, int]], ...] = (
    _picks("Y<int T::*, const int[4]>", "Y<int S::*, int[5]>", True),
    _picks("Y<T, int S::*>", "Y<int, const int S::*>", True),
    _picks("Y<T, int S::*>", "Y<int, int V::*>", False),
    _picks("Y<T, int S::*>", "Y<int, int S::* const>", False),
    _picks("T S::*", "int S::*", True),
    _picks("T (S::*)(int)", "int (S::*)(int) const", True),
    _picks("Y<T, T>", "Y<int, int>", True),
    _picks("Y<T, T>", "Y<int, char>", False),
    _picks("Y<T, T>", "Y<const int, int>", False),
    _picks("Y<const T, T>", "Y<const int, int>", True),
    _picks("Y<const T, T>", "Y<const int, const int>", False),
    _picks("Y<T[4], T>", "Y<int[5], int>", True),
    _picks("Y<T[4], T>", "Y<int[5], char>", False),
    _picks("Y<T, void (*)(T)>", "Y<const int, void (*)(int)>", False),
    _picks("Y<Z<N>, Z<N> >", "Y<Z<3>, Z<5> >", False),
    _picks("Y<int[N], Z<N> >", "Y<int[3], Z<5> >", False),
    _picks("Y<int[N], Z<N> >", "Y<int[3], Z<3> >", True),
)
# Whether what one that takes a type of a template with parameters is told to have for that is what the template has
# for all others: it is only if no such type is one that the specialization is for. Any may be, if that is not said.
OF_ASKED: tuple[tuple[str, str, bool], ...] = (
    ("Y<T, T>", "Y<U, char>", False), ("Y<T, T>", "Y<U, U>", False), ("Y<T, T>", "Y<U, W>", False),
    ("Y<T, T>", "Y<U*, int>", True), ("Y<T, T>", "Y<U*, int*>", False), ("Y<T, T>", "Y<U, X<U> >", True),
    ("Y<int, char>", "Y<U, U>", True), ("Y<int, int>", "Y<U, U>", False), ("Y<int, char>", "Y<U, W>", False),
    ("Y<Y<T, T>, Y<int, char> >", "Y<Y<int, char>, Y<U, U> >", True),
    ("Y<Y<T, int>, Y<T, T> >", "Y<Y<U, W>, Y<W, char> >", True),
    ("Y<Y<T, int>, Y<T, T> >", "Y<Y<U, W>, Y<W, U> >", False),
    # What does not count in an argument that depends on a parameter tells nothing of one that is asked for.
    ("Y<T, Y<Y<T, int[4]>, int[5]> >", "Y<char, Y<Y<char, U>, U> >", False),
    ("Y<T, Y<const int[4], int[5]> >", "Y<char, Y<U, U> >", True),
    ("Y<Y<const T, int>, int>", "Y<Y<U, U>, int>", False), ("Y<const int, int>", "Y<U, U>", True),
    ("Y<Y<T, int*>, int>", "Y<Y<int* const, U>, U>", True),
    # Nor does what a function takes: that has lost its qualifiers.
    ("Y<const int, void (*)(int)>", "Y<U, void (*)(U)>", False),
    ("Y<int, void (*)(char*)>", "Y<U, void (*)(U*)>", True),
    ("Y<int S::*, char S::*>", "Y<U S::*, U S::*>", True), ("Y<int S::*, int V::*>", "Y<int U::*, int U::*>", True),
    ("Y<int S::*, int V::*>", "Y<int U::*, int W::*>", False),
)  # fmt: skip


def asked(some: str, given: str) -> tuple[str, str]:
    """A text, and the head of a function in it that takes what a template is for a type with parameters."""
    ahead = "template<class T>" if "T" in some else "template<>"
    return (
        f"{_S}template<class T> struct X; {_Y}{ahead} struct I<{some} > {{ typedef int P; }};",
        f"template<class U, class W> int f(typename I<{given} >::P a)",
    )


_SPACES = "namespace A { template<int N> struct W; } namespace B { template<class T> struct W; } "
_NUMBERS = "template<int N, int M> struct Z2; struct S; struct V; "
_ONE = "typename I<%s >::P a#"
_PLAIN, _OF_U = "int f({})", "template<class U> int f({})"
_NINE = ", ".join(["int"] * 9)
# As `SHAPED` in `overload_loose`, with the head that asks: at most 8 times the work for 8 times as many.
TIED_FOR = (
    (f"{_I}{_SPACES}", _FOR_SOME % "Y<T[# + 1], Y<B::W<int>, A::W<5> > >",
     "I<Y<int[7], Y<A::W<5>, B::W<int> > > >::P a#", _PLAIN),
    (_I, _FOR_SOME % "int (*)(%, Y<T, T>, Y<int, char>)", _ONE % f"int (*)({_NINE}, Y<int, char>, Y<U, U>)", _OF_U),
    (_I, _FOR_SOME % "Y<T[# + 1], Y<T, T> >", "I<Y<int[7], Y<int, char> > >::P a#", _PLAIN),
    (_I, _FOR_SOME % "int (*)(%, Y<T, T>)", f"I<int (*)({_NINE}, Y<int, char>)>::P a#", _PLAIN),
    (_I, _FOR_SOME % "Y<T[# + 1], Y<int, char> >", _ONE % "Y<int[7], Y<U, U> >", _OF_U),
    (_I, _FOR_SOME % "Y<T[# + 1], int (*)(X<int>*, X<char>*, @)>", _ONE % "Y<int[7], int (*)(X<U>*, X<U>*, $)>",
     _OF_U),
    (_I, _FOR_SOME % "Y<T[# + 1], Y<Y<T, T>, Y<int, char> > >", _ONE % "Y<int[7], Y<Y<int, char>, Y<U, U> > >", _OF_U),
    (_I, _FOR_SOME % "Y<T[# + 1], Y<Y<T, int>, Y<T, T> > >", _ONE % "Y<U[7], Y<Y<U, W>, Y<W, char> > >",
     "template<class U, class W> int f({})"),
    (_I, _FOR_SOME % "Y<T[# + 1], Y<T, X<T> > >", _ONE % "Y<U[7], Y<U, U> >", _OF_U),
    (_I, _FOR_SOME % "Y<T[# + 1], Y<T, T> >", _ONE % "Y<int[7], Y<U*, int> >", _OF_U),
    (f"{_I}{_NUMBERS}", _FOR_SOME % "Y<T[# + 1], int S::*>", "I<Y<int[7], int V::*> >::P a#", _PLAIN),
    (f"{_I}{_NUMBERS}", (_FOR_SOME % "Y<T[# + 1], Z2<N, N> >").replace("class T>", "class T, int N>", 1),
     "I<Y<int[7], Z2<3, 5> > >::P a#", _PLAIN),
    (_I, f"struct S#; {_FOR_SOME % 'Y<S#, Y<T, S#> >'}", _ONE % "Y<U, Y<int, U> >", _OF_U),
)  # fmt: skip
