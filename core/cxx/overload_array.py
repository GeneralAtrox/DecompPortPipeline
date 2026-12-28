"""Units and texts for `overload_plants` with qualified arrays of pointers. CodeWarrior GC 2.6 has the `const` of a
`const A`, if `A` is an `int*[3]`, at the `int` and not at the pointers, and so the one of a `const T` for that. MSVC 6.5
has it where C++ says (C++98 8.3.4/1). See `written_places` for what templates change in this.
"""
from __future__ import annotations

from core.cxx.overload_cases import OPEN, Unit
from core.cxx.overload_loose import _FOR_SOME, _I
from core.cxx.overload_member import _of_hidden, _picks
from core.cxx.overload_tied import _NUMBERS, _OF_U, _ONE, _S

_ARRAYS = (
    "typedef int* A[3];\ntypedef int* AA[2][3];\ntypedef int S::* MA[3];\ntypedef int* S::* MPA[3];\n"
    "typedef int** PPA[3];\ntypedef int* const PCA[3];\ntypedef const int* CPA[3];\ntypedef int (*PA)[3];\n"
    "typedef int (*FA[3])(int);\ntypedef int (S::*MFA[3])(int);\ntypedef int (*APA[2])[3];\ntypedef S SA[3];\n"
)
# Where the `const` is told of `T`, of a type that the class makes of it, of one that another class does, and of an
# array whose length is a parameter.
_MAKERS = (
    "template<class T, class U> struct Y { int n; };\n"
    "template<class T> struct J { typedef X<const T> P; typedef X<volatile T> VP; typedef X<const T*> PP;\n"
    "typedef Y<const T, T> TP; typedef X<void (*)(const T)> F; };\n"
    "template<class T> struct K { typedef T A[2]; typedef T* PA[2]; typedef X<const A> P; typedef X<const PA> PP; };\n"
    "template<class T> struct L { typedef X<const typename K<T>::A> P; typedef X<const typename K<T>::PA> PP; };\n"
    "template<class T, int N> struct Z { typedef T A[N]; typedef X<const A> P; typedef X<const T[N]> PN; };\n"
)
_HEADER = f"{_S}template<class T> struct X {{ int n; }};\n{_ARRAYS}{_MAKERS}"
_OPEN_RIVAL = "Id<float>::Q"


def _of_array(taken: str, codewarrior: str, msvc: str = "", rival: str = _OPEN_RIVAL) -> Unit:
    """One that takes such an array, or an instance for one, beside another that may take the same."""
    used = "a->n" if taken.startswith(("X<", "J<", "K<", "L<", "Z<")) else "a[0] != 0" if "&" in taken else "a != 0"
    return Unit(
        f"inline int f({rival} x) {{ return (x != 0)$; }}\n",
        f"int f({taken}) {{ return f(1.5f) + q({used})$; }}\n",
        (f"?f@@YAH{msvc}@Z" if msvc else "", f"f__F{codewarrior}"),
        f"{OPEN}{_HEADER}inline int f(float x);\ninline int f({rival} x);\nint f({taken});\n",
    )


def _instance(taken: str, codewarrior: str, msvc: str = "", rival: str = _OPEN_RIVAL) -> Unit:
    return _of_array(f"{taken}* a", f"P{codewarrior}", f"PAU?$X@{msvc}@@" if msvc else "", rival)


_OF_ARRAY_BOX = "int*[3]", "f__10Box<A3_Pi>Fi"
_IN_BOX = "a member of a class whose base may hide its parameter, for"
ARRAY = {
    "one that takes a `const` array of pointers": _of_array("const A a", "PPCi", "QBQAH"),
    "one that takes a `volatile` array of pointers": _of_array("volatile A a", "PPVi", "QCRAH"),
    "one that takes a reference to a `const` array of pointers": _of_array("const A& a", "RA3_PCi", "AAY02QAH"),
    "one that takes a pointer to a `const` array of pointers": _of_array("const A* a", "PA3_PCi", "PAY02QAH"),
    "one that takes a function of a `const` array of pointers": _of_array(
        "void (*a)(const A)", "PFPPCi_v", "P6AXQBQAH@Z"
    ),
    "one that takes a `const` array of arrays of pointers": _of_array("const AA a", "PA3_PCi", "QAY02QAH"),
    "one that takes an instance for a `const` array of pointers": _instance("X<const A>", "9X<A3_PCi>", "$$BY02QAH"),
    "one that takes an instance for a `volatile` array of pointers": _instance(
        "X<volatile A>", "9X<A3_PVi>", "$$BY02RAH"
    ),
    "one that takes an instance for a `const` array of arrays of pointers": _instance(
        "X<const AA>", "12X<A2_A3_PCi>", "$$BY112QAH"
    ),
    "one that takes an instance for a `const` array of pointers to members": _instance(
        "X<const MA>", "11X<A3_M1SCi>", "$$BY02QQS@@H"
    ),
    "one that takes an instance for a `const` array of members that are pointers": _instance(
        "X<const MPA>", "12X<A3_M1SPCi>", "$$BY02QQS@@PAH"
    ),
    "one that takes an instance for a `const` array of pointers to pointers": _instance(
        "X<const PPA>", "10X<A3_PPCi>", "$$BY02QAPAH"
    ),
    "one that takes an instance for a `const` array of `const` pointers": _instance(
        "X<const PCA>", "10X<A3_CPCi>", "$$BY02QAH"
    ),
    "one that takes an instance for a `volatile` array of pointers to `const`": _instance(
        "X<volatile CPA>", "10X<A3_PCVi>", "$$BY02RBH"
    ),
    "one that takes an instance for a `const` array of pointers to functions": _instance(
        "X<const FA>", "12X<A3_PCFi_i>", "$$BY02Q6AHH@Z"
    ),
    "one that takes an instance for a `const` array of pointers to member functions": _instance(
        "X<const MFA>", "19X<A3_M1SCFPCvPvi_i>", "$$BY02Q8S@@AEHH@Z"
    ),
    "one that takes an instance for a `const` array of pointers to arrays": _instance(
        "X<const APA>", "12X<A2_PA3_Ci>", "$$BY01QAY02H"
    ),
    "one that takes an instance for a `const` pointer to an array": _instance("X<const PA>", "9X<CPA3_i>", "QAY02H"),
    "one that takes an instance for a `const` array of classes": _instance(
        "X<const SA>", "9X<A3_C1S>", "$$BY02$$CBUS@@"
    ),
    "one that takes an instance for a reference to a `const` array of pointers": _instance(
        "X<const A&>", "10X<RA3_PCi>", "AAY02QAH"
    ),
    "one that takes an instance for a function of a `const` array of pointers": _instance(
        "X<void (*)(const A)>", "11X<PFPPCi_v>", "P6AXQBQAH@Z"
    ),
    "one that takes an instance for an array of `const` pointers": _instance(
        "X<int* const[3]>", "9X<A3_CPi>", "$$BY02QAH"
    ),
    "one that takes an instance for a `const` parameter that is an array of pointers": _instance(
        "J<int*[3]>::P", "9X<A3_PCi>", "$$BY02QAH"
    ),
    "one that takes an instance for a `volatile` parameter that is an array of pointers": _instance(
        "J<int*[3]>::VP", "9X<A3_PVi>", "$$BY02RAH"
    ),
    "one that takes an instance for a pointer to a `const` parameter that is an array of pointers": _instance(
        "J<int*[3]>::PP", "10X<PA3_PCi>", "PAY02QAH"
    ),
    "one that takes an instance for a parameter that is an array of pointers and a `const` one": _of_array(
        "J<int*[3]>::TP* a", "P15Y<A3_PCi,A3_Pi>", "PAU?$Y@$$BY02QAH$$BY02PAH@@"
    ),
    "one that takes an instance for a `const` parameter that is an array of arrays of pointers": _instance(
        "J<int*[2][3]>::P", "12X<A2_A3_PCi>", "$$BY112QAH"
    ),
    "one that takes an instance for a `const` parameter that is an array of pointers to members": _instance(
        "J<int S::*[3]>::P", "11X<A3_M1SCi>", "$$BY02QQS@@H"
    ),
    "one that takes an instance for a `const` parameter that is a pointer": _instance("J<int*>::P", "6X<CPi>", "QAH"),
    "one that takes an instance for a `const` array of a parameter that is a pointer": _instance(
        "K<int*>::P", "9X<A2_CPi>", "$$BY01QAH"
    ),
    "one that takes an instance for a `const` array of pointers to a parameter that is one": _instance(
        "K<int*>::PP", "10X<A2_PCPi>", "$$BY01QAPAH"
    ),
    "one that takes an instance for a `const` array of a parameter that is an array of pointers": _instance(
        "K<int*[3]>::P", "12X<A2_A3_PCi>", "$$BY112QAH"
    ),
    "one that takes an instance for a `const` array of pointers that a class of a parameter names": _instance(
        "L<int*>::P", "9X<A2_PCi>", "$$BY01QAH"
    ),
    "one that takes an instance for such an array of pointers to pointers": _instance(
        "L<int*>::PP", "10X<A2_PPCi>", "$$BY01QAPAH"
    ),
    "one that takes an instance for a `const` array whose length is a parameter": _instance(
        "Z<int*, 3>::P", "9X<A3_PCi>", "$$BY02QAH"
    ),
    "one that takes an instance for an array of `const` types whose length is a parameter": _instance(
        "Z<int*, 3>::PN", "9X<A3_PCi>", "$$BY02QAH"
    ),
    # What a function takes that is a `const T`, and which of two functions a `const` ahead of them is for: that isn't
    # told, so that no other one is taken for the target.
    "one that takes an instance for a function of a `const` parameter that is an array of pointers": _instance(
        "J<int*[3]>::F", "12X<PFA3_Pi_v>", "P6AXQBQAH@Z"
    )._replace(filled=""),
    "one that takes an instance for a function that gives another one of a `const int`": _instance(
        "X<const int (*(*)(int))(char)>", "13X<PFi_PCFc_i>", "P6AP6A?BHD@ZH@Z"
    )._replace(filled=""),
    # What the qualifiers of the two are is told, and that they are at other places.
    "one that takes a `const` array of pointers beside one that takes `const` pointers": _of_array(
        "const A a", "PPCi", rival="int* const*"
    ),
    "one that takes an instance for a `const` array of pointers beside one for `const` pointers": _instance(
        "X<const A>", "9X<A3_PCi>", rival="X<int* const[3]>*"
    ),
    "one that takes an instance for `const` pointers beside one for a `const` array of pointers": _instance(
        "X<int* const[3]>", "9X<A3_CPi>", rival="X<const A>*"
    ),
    "one that takes an instance for a `const` array of a parameter beside one that a class names": _instance(
        "K<int*>::P", "9X<A2_CPi>", rival="L<int*>::P*"
    ),
    f"{_IN_BOX} a `const` one that is an array of pointers": _of_hidden(
        "X<const int*[3]>", "::X<const T>", *_OF_ARRAY_BOX
    ),
    # The other one may be this very member for `int*[3]`, which would then be the one of the symbol.
    f"{_IN_BOX} a `const` one that is an array of pointers, beside another": _of_hidden(
        "X<const int*[3]>", "::X<const T>", *_OF_ARRAY_BOX, _OPEN_RIVAL
    )._replace(filled=""),
    f"{_IN_BOX} a `volatile` one that is an array of pointers": _of_hidden(
        "X<volatile int*[3]>", "::X<volatile T>", *_OF_ARRAY_BOX
    ),
    f"{_IN_BOX} a pointer to a `const` one that is an array of pointers": _of_hidden(
        "X<const int* (*)[3]>", "::X<const T*>", *_OF_ARRAY_BOX
    ),
    f"{_IN_BOX} a `const` one that is an array of pointers, and itself": _of_hidden(
        "Y<const int*[3], int*[3]>", "::Y<const T, T>", *_OF_ARRAY_BOX
    ),
    f"{_IN_BOX} a `const` one that is an array of arrays of pointers": _of_hidden(
        "X<const int*[2][3]>", "::X<const T>", "int*[2][3]", "f__13Box<A2_A3_Pi>Fi"
    ),
    f"{_IN_BOX} a `const` one that is an array of pointers to members": _of_hidden(
        "X<const int S::*[3]>", "::X<const T>", "int S::*[3]", "f__12Box<A3_M1Si>Fi"
    ),
}  # fmt: skip


def _picks_of(some: str, given: str, is_special: bool) -> tuple[str, dict[str, int]]:
    """As in `overload_member`, where a type may be an array by a name."""
    text, wanted = _picks(some, given, is_special)
    return f"struct S; typedef int* A[3]; typedef const A CA; typedef int* const PC[3]; {text}", wanted


# As in `overload_picks`.
OF_ARRAY: tuple[tuple[str, dict[str, int]], ...] = (
    _picks_of("const T", "CA", True), _picks_of("const T", "PC", False), _picks_of("X<const T>", "X<CA>", True),
    _picks_of("X<const T>", "X<PC>", False), _picks_of("const T*", "CA*", True), _picks_of("const T*", "PC*", False),
    _picks_of("Y<const T, T>", "Y<CA, A>", True), _picks_of("Y<const T, T>", "Y<PC, A>", False),
    _picks_of("Y<const T, T>", "Y<const int* const[3], PC>", True), _picks_of("X<const int*[3]>", "X<CA>", True),
    _picks_of("X<int* const[3]>", "X<CA>", False), _picks_of("X<int* const[3]>", "X<PC>", True),
    ("typedef int* A[3]; int f(const A a) {1;} int f(int* const* a) {2;}", {"f__FPPCi": 1, "f__FPCPi": 2}),
    ("typedef int* A[3]; int f(const A& a) {1;} int f(volatile A& a) {2;}", {"f__FRA3_PCi": 1, "f__FRA3_PVi": 2}),
    # One function gives another: which of them has the `const` CodeWarrior tells in its own way.
    ("template<class T> struct X; int f(X<const int (*(*)(int))(char)>* a) {1;} int f(float a) {2;}",
     {"f__FP13X<PFi_PCFc_i>": 1, "f__Ff": 2}),
    # MSVC 6.5 has all of them where C++ says.
    ("typedef int* A[3]; int f(const A a) {1;} int f(const int** a) {2;}", {"?f@@YAHQBQAH@Z": 1, "?f@@YAHPAPBH@Z": 2}),
    ("typedef int* A[3]; template<class T> struct X; int f(X<const A>* a) {1;} int f(X<const int*[3]>* a) {2;}",
     {"?f@@YAHPAU?$X@$$BY02QAH@@@Z": 1, "?f@@YAHPAU?$X@$$BY02PBH@@@Z": 2}),
)  # fmt: skip
# As `ASKED_OF` in `overload_member`.
ASKED_OF_ARRAY: tuple[tuple[str, str, bool], ...] = (
    ("X<const int*[3]>", "X<const U>", False), ("X<const int*[3]>", "X<volatile U>", True),
    ("X<const int S::*[3]>", "X<const U>", False), ("X<const int*[2][3]>", "X<const U>", False),
    ("X<const int* (*)[3]>", "X<const U*>", False), ("Y<const int*[3], int*[3]>", "Y<const U, U>", False),
    ("Y<int* const[3], int*[3]>", "Y<const U, U>", True), ("Y<const int*[3], char*[3]>", "Y<const U, U>", True),
    ("Y<const T, T>", "Y<const int*[3], U>", False), ("Y<T[3], const int*[3]>", "Y<U, volatile U>", False),
    # Of a pointer that a function takes a `T` has the qualifiers, though they are no part of the function.
    ("Y<int (*)(T), T>", "Y<int (*)(int* volatile), U>", False),
)  # fmt: skip
# As `TIED_FOR` in `overload_tied`.
ARRAY_FOR = (
    (f"{_I}{_NUMBERS}", _FOR_SOME % "Y<T[# + 1], X<const char*[3]> >", _ONE % "Y<int*[7], X<const U> >", _OF_U),
    (f"{_I}{_NUMBERS}", _FOR_SOME % "Y<T[# + 1], Y<const T, const char*[3]> >",
     _ONE % "Y<int*[7], Y<const int*, const U> >", _OF_U),
)  # fmt: skip
