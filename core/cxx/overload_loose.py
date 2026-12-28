"""Units and texts for `overload_plants` in which CodeWarrior GC 2.6 takes more or other than C++ says: whether a
reference keeps a `const`, which specialization is for an array or a qualified type, and the arguments behind what a
conversion gives. Then headers whose specializations are all of another shape.
"""
from __future__ import annotations

from core.cxx.overload_cases import OPEN, Unit
from core.cxx.overload_special import _of_type

_RI, _RI_MSVC = "f__FP5X<Ri>", "?f@@YAHPAU?$X@AAH@@@Z"
_J = "template<class T> struct J {{ typedef {} U; typedef X<const U> P; }};\n"
_IN = (
    "template<class T> struct X { int n; }; template<class T> struct L { typedef T V; };\n"
    "template<class T> struct J { typedef X<const typename L<int&>::V> P; };"
)
_CLASSES = "template<class T> struct X { int n; };\ntemplate<class T> struct W { int n; };\n"


def _of_special(written: str, taken: str, used: str, argument: str, symbol: str, lean: str = "") -> Unit:
    """A member of what a template is for some arguments, beside one of what it is for all others."""
    body = "template<class T> int Box<{}>::f({}) {{ return q({})$; }}\n"
    return Unit(
        body.format("T", taken.replace("T", "int"), used), body.format(written, taken, used)
        + f"template struct Box<{argument}>;\ntemplate struct Box<int>;\n", ("", symbol),
        f"{_CLASSES}{lean}template<class T> struct Box {{ int n; int f({taken.replace('T', 'int')}); }};\n"
        f"template<class T> struct Box<{written}> {{ int n; int f({taken}); }};\n",
    )


def _of_open_special(written: str, taken: str, argument: str, given: str, symbol: str, lean: str = "") -> Unit:
    """A member of what a template is for some arguments, beside another one of the same instance."""
    return Unit(
        f"template<> inline int Box<{argument}>::f(Id<float>::Q x) {{ return (int)x$; }}\n",
        f"template<class T> int Box<{written}>::f({taken}) {{ return q((int)a)$; }}\n"
        f"typedef int (Box<{argument}>::*Pf)({given});\nPf use_f() {{ return &Box<{argument}>::f; }}\n", ("", symbol),
        f"{OPEN}{_CLASSES}{lean}template<class T> struct Box {{ int n; }};\n"
        f"template<class T> struct Box<{written}> {{ int n; inline int f(float x); int f({taken}); }};\n",
    )


def _of_conversion(rival: str, own: str, given: str, symbol: str, more: str = "") -> Unit:
    """A conversion that is a template, beside another conversion of the class."""
    ahead, _, result = own.rpartition("operator ")
    return Unit(
        f"{rival.replace('operator', 'S::operator')}() {{ return {more or '0'}$; }}\n",
        f"{ahead}S::operator {result}() {{ return ({result})q(n)$; }}\n{given} use_s(S& s) {{ return s; }}\n",
        ("", symbol), f"{_CLASSES}struct S {{ int n; {rival}(); {own}(); }};\n", filled=" + 3",
    )


LOOSE = {
    "one that takes an instance for a reference of a class in its namespace": _of_type(
        "N::J<int&>::P* a", "a->n", "?f@@YAHPAU?$X@AAH@N@@@Z", "f__FPQ21N5X<Ri>", lean=f"namespace N {{ {_IN} }}\n"
    ),
    "one that takes an instance for a reference of a class in its class": _of_type(
        "Outer::J<int&>::P* a", "a->n", "", "f__FPQ25Outer5X<Ri>", lean=f"struct Outer {{ {_IN} }};\n"
    ),
    "one that takes an instance for a `const` name of a reference to its parameter": _of_type(
        "J<int>::P* a", "a->n", _RI_MSVC, _RI, lean=_J.format("T&")
    ),
    "one that takes an instance for a `const` name of a reference to an array of its parameter": _of_type(
        "J<int>::P* a", "a->n", "?f@@YAHPAU?$X@AAY03H@@@Z", "f__FP8X<RA4_i>",
        lean="template<class T> struct J { typedef T (&U)[4]; typedef X<const U> P; };\n",
    ),
    "one that takes an instance for a reference that a base names as its parameter": _of_type(
        "J<int&>::P* a", "a->n", _RI_MSVC, _RI,
        lean="struct B0 { typedef int& U; };\ntemplate<class U> struct J : B0 { typedef X<const U> P; };\n",
    ),
    "a member of an instance for a `const volatile` reference": _of_open_special(
        "X<const T> ", "X<T>* a", "Mk<int&>::P ", "X<volatile Mk<int&>::V>*", "f__13Box<7X<CVRi>>FP6X<VRi>",
        "template<class T> struct Mk { typedef T V; typedef X<const volatile T> P; };\n",
    )._replace(own="template<class T> int Box<X<const T> >::f(X<T>* a) { return q((int)a)$; }\n"
               "template struct Box<Mk<int&>::P>;\n"),
    "a member of what a template is for an array, of another length": _of_special(
        "T[4]", "T* a", "a[0]", "int[5]", "f__9Box<A5_i>FPi"
    ),
    "a member of what a template is for an array, of the same length": _of_special(
        "T[4]", "T* a", "a[0]", "int[4]", "f__9Box<A4_i>FPi"
    ),
    "a member of what a template is for an array of arrays": _of_special(
        "T[2][4]", "T* a", "a[0]", "int[3][5]", "f__12Box<A3_A5_i>FPi"
    ),
    "a member of what a template is for a reference to an array": _of_special(
        "T(&)[4]", "T* a", "a[0]", "int(&)[5]", "f__10Box<RA5_i>FPi"
    ),
    "a member of what a template is for an instance for an array": _of_special(
        "X<T[4]> ", "T* a", "a[0]", "X<int[5]> ", "f__13Box<7X<A5_i>>FPi"
    ),
    "a member of what a template is for a pointer": _of_special("T*", "T* a", "a[0]", "int*", "f__7Box<Pi>FPi"),
    "a conversion that is a template, beside one to a number": _of_conversion(
        "operator float", "template<class T> operator X<T>*", "X<int>*", "__opP4X<i><i>__1SFv", "1.0f"
    ),
    "a conversion that is a template, beside another one": _of_conversion(
        "template<class T> operator W<T>*", "template<class T> operator X<T>*", "X<int>*", "__opP4X<i><i>__1SFv",
        "(W<T>*)8",
    )._replace(filled=" + 3"),
    "a conversion to a pointer to its parameter": _of_conversion(
        "operator float", "template<class T> operator T*", "int*", "__opPi<i>__1SFv", "1.0f"
    ),
}  # fmt: skip

_BOX = "template<class T> struct Box { int f(int a); }; template<class T> int Box<T>::f(int a) {1;} "
_SOME = "template<class T> struct Box<%s> { int f(int a); }; template<class T> int Box<%s>::f(int a) {%d;} "
_S = "template<class T> struct W; template<int N> struct Z; struct V; struct S { %s }; "


def _for_some(some: str, wanted: dict[str, int], more: str = "") -> tuple[str, dict[str, int]]:
    """Which instances a member of the template for `some` arguments is that of: 2, and 1 of all others."""
    return f"{_BOX}{_SOME % (some, some, 2)}{more}", {
        f"f__{len(one) + 5}Box<{one}>Fi": at for one, at in wanted.items()
    }  # fmt: skip


def _of_ref(says: str, used: str, symbol: str) -> tuple[str, dict[str, int]]:
    """What becomes of a `const` in the `P` that is `used`, as the symbol has it."""
    others = {
        symbol.replace(f"{len(one) + 3}X<{one}>", f"{len(other) + 3}X<{other}>")
        for one, other in (("Ri", "CRi"), ("CRi", "Ri"), ("RA4_i", "CRA4_i")) if f"X<{one}>" in symbol
    }  # fmt: skip
    return f"{says} int f({used}* a) {{1;}} int f(char* a) {{2;}}", {symbol: 1, **dict.fromkeys(others, 0)}


def _of_conversions(*written: str) -> str:
    named = [one.replace("operator", "S::operator") for one in written]
    return _S % " ".join(f"{one}();" for one in written) + " ".join(
        f"{one}() {{{at};}}" for at, one in enumerate(named, 1)
    )  # fmt: skip


_INNER = (
    "{ template<class T> struct X; template<class T> struct L { typedef T V; typedef int& U; };"
    " template<class T> struct J { %s }; }"
)
# As in `overload_picks`.
OF_LOOSE: tuple[tuple[str, dict[str, int]], ...] = (
    _of_ref(f"namespace N {_INNER % 'typedef X<const typename L<int&>::V> P;'}", "N::J<int&>::P", "f__FPQ21N5X<Ri>"),
    _of_ref(f"namespace N {_INNER % 'typedef X<const typename L<T>::V> P;'}", "N::J<int&>::P", "f__FPQ21N6X<CRi>"),
    _of_ref(f"namespace N {_INNER % 'typedef X<const typename L<T>::U> P;'}", "N::J<int&>::P", "f__FPQ21N6X<CRi>"),
    _of_ref(f"struct Outer {_INNER % 'typedef typename L<int&>::V W; typedef X<const W> P;'};", "Outer::J<int&>::P",
            "f__FPQ25Outer5X<Ri>"),
    _of_ref("template<class T> struct L { typedef T V; typedef int& U; }; template<class T> struct J { typedef L<T> K;"
            " typedef X<const typename K::U> P; };", "J<int&>::P", "f__FP6X<CRi>"),
    _of_ref("template<class T> struct J { typedef T& U; typedef U W; typedef X<const W> P; };", "J<int>::P", _RI),
    _of_ref("template<class T> struct J { typedef T (&U)[4]; typedef X<const U> P; };", "J<int>::P", "f__FP8X<RA4_i>"),
    _of_ref("template<class T> struct J { typedef T W; typedef W& U; typedef X<const U> P; };", "J<int>::P", _RI),
    _of_ref("struct B0 { typedef int& U; }; struct B1 : B0 {}; template<class U> struct J : B1 { typedef X<const U> P;"
            " };", "J<int&>::P", _RI),
    _of_ref("template<class T> struct B1 { typedef T U; };"
            " template<class U> struct J : B1<int&> { typedef X<const U> P;"
            " };", "J<int&>::P", _RI),
    _of_ref("template<class T> struct J { struct In { typedef int& T; typedef X<const T> Q; };"
            " typedef typename In::Q P;"
            " };", "J<int&>::P", _RI),
    # No length counts, nor a qualifier but that of a parameter or a pointer.
    _for_some("T[4]", {"A5_i": 2, "A4_i": 2, "A5_A4_i": 2, "A4_A5_i": 2, "A5_Ci": 2, "i": 1, "Pi": 1, "PA4_i": 1}),
    _for_some("T[2][4]", {"A3_A5_i": 2, "A2_A4_i": 2, "A2_A3_A4_i": 2, "A2_i": 1}),
    _for_some("T(*)[4]", {"PA5_i": 2, "PA4_A5_i": 2, "Pi": 1}),
    _for_some("T(&)[4]", {"RA5_i": 2, "RA5_A4_i": 2, "Ri": 1}),
    _for_some("const T[4]", {"A5_Ci": 2, "A5_i": 1, "A4_i": 1, "A4_Vi": 1}),
    _for_some("X<T[4]>", {"7X<A5_i>": 2, "4X<i>": 1}),
    _for_some("Y<T, const int[4]>", {"9Y<i,A5_i>": 2, "9Y<i,A5_c>": 1}),
    _for_some("Y<T, const int>", {"6Y<i,i>": 2, "7Y<i,Ci>": 2, "8Y<i,CPi>": 1}),
    _for_some("Y<T, int*>", {"8Y<i,PCi>": 2, "8Y<i,CPi>": 1}),
    _for_some("Y<T, X<int[4]>*>", {"14Y<i,P7X<A4_i>>": 2, "15Y<i,PC7X<A4_i>>": 2, "14Y<i,P7X<A5_i>>": 1}),
    _for_some("Y<T, T>", {"6Y<i,i>": 2, "6Y<i,c>": 1, "7Y<i,Ci>": 1}),
    _for_some("T[4]", {"A5_i": 3, "A4_i": 2, "A5_c": 2},
              "template<> struct Box<int[5]> { int f(int a); }; int Box<int[5]>::f(int a) {3;}"),
    _for_some("T[4]", {"A3_i": 2, "A2_A4_i": 3}, _SOME % ("T[2][4]", "T[2][4]", 3)),
    _for_some("T*", {"PCi": 3, "Pi": 2, "i": 1}, _SOME % ("const T*", "const T*", 3)),
    (f"{_BOX}template<> struct Box<int[4]> {{ int f(int a); }}; int Box<int[4]>::f(int a) {{2;}}", {
        "?f@?$Box@$$BY03H@@QAEHH@Z": 2, "?f@?$Box@$$BY04H@@QAEHH@Z": 1, "f__9Box<A4_i>Fi": 2, "f__9Box<A5_i>Fi": 1,
    }),
    ("template<class T> struct I { typedef float P; }; template<class T> struct I<T(*)(int(*)[4])> { typedef int P; };"
     " int f(I<int(*)(int(*)[5])>::P a) {1;} int f(float a) {2;}", {"f__Fi": 1, "f__Ff": 2}),
    ("template<class T> struct Box; template<class T> struct Box<X<const T> > { int f(X<T>* a); int f(char* a); };"
     " template<class T> int Box<X<const T> >::f(X<T>* a) {1;}"
     " template<class T> int Box<X<const T> >::f(char* a) {2;}", {
        "f__13Box<7X<CVRi>>FP6X<VRi>": 1, "f__13Box<7X<CVRi>>FP5X<Ri>": 0, "f__13Box<7X<CVRi>>FPc": 2,
    }),
    # Only what stands behind the type that a conversion gives are arguments of its own.
    (_of_conversions("operator float", "template<class T> operator X<T>*", "template<class T> operator W<T>*"), {
        "__opf__1SFv": 1, "__opP4X<i><i>__1SFv": 2, "__opP4X<c><c>__1SFv": 2, "__opP4W<c><c>__1SFv": 3,
        "__opP4X<i><c>__1SFv": 0, "__opP4X<i>__1SFv": 0,
    }),
    (_of_conversions("operator X<int>*", "template<class T> operator X<T>*"), {
        "__opP4X<i>__1SFv": 1, "__opP4X<c><c>__1SFv": 2, "__opP4X<i><i>__1SFv": 2,
    }),
    (_of_conversions("operator float", "template<class T> operator T*"), {
        "__opPi<i>__1SFv": 2, "__opP4X<i><4X<i>>__1SFv": 2, "__opf__1SFv": 1,
    }),
    (_of_conversions("operator float", "template<class T> operator T"), {
        "__op1V<1V>__1SFv": 2, "__op4X<i><4X<i>>__1SFv": 2, "__opi<i>__1SFv": 2,
    }),
    (_of_conversions("operator float", "template<int N> operator Z<N>*", "operator char*"), {
        "__opP4Z<4><4>__1SFv": 2, "__opPc__1SFv": 3,
    }),
    ("template<class T> struct J { typedef X<const T> P; };"
     " template<class T> struct Box { operator typename J<T>::P*(); operator X<T>*(); operator float(); };"
     " template<class T> Box<T>::operator typename J<T>::P*() {1;}"
     " template<class T> Box<T>::operator X<T>*() {2;} template<class T> Box<T>::operator float() {3;}", {
        "__opP6X<CRi>__7Box<Ri>Fv": 1, "__opP5X<Ri>__7Box<Ri>Fv": 2, "__opf__7Box<Ri>Fv": 3,
        "__opP5X<Ci>__6Box<i>Fv": 1, "__opP4X<i>__6Box<i>Fv": 2,
    }),
    ("template<class T> struct Box { operator X<T>*(); operator float(); }; template<class T> Box<T>::operator X<T>*()"
     " {1;} template<class T> Box<T>::operator float() {2;}", {
        "??B?$Box@AAH@@QAEPAU?$X@AAH@@XZ": 1, "??B?$Box@AAH@@QAEMXZ": 2,
    }),
)  # fmt: skip


def shaped(text: str, at: int) -> str:
    """A text that is said many times over, for one of these. A `$` is a list of types that has another shape for
    each, but is as long, and an `@` one in which the pointers are to the parameter of a template. A `~` is half of
    a `$`, which is longer the more pointers it has, and a `%` has the parameter itself for each of these."""
    is_set = [at >> bit & 1 for bit in range(9)]
    both = [*is_set, *(not bit for bit in is_set)]
    lists = (("$", both, "int*"), ("@", both, "T*"), ("~", is_set, "int*"), ("%", is_set, "T"))
    for sign, bits, one in lists:
        text = text.replace(sign, ", ".join(one if bit else "int" for bit in bits))
    return text.replace("#", str(at))


_I = (
    "template<class T> struct I { typedef float P; };"
    " template<class T> struct X; template<class T, class U> struct Y; "
)
_FOR = "template<> struct I<%s> { typedef int P; };"
_FOR_SOME = "template<class T> struct I<%s> { typedef int P; };"
# As `ASKED_FOR` in `overload_bound`, but no two are of one shape.
SHAPED = (
    (_I, _FOR % "int (*)($)", "I<char (*)($)>::P a#"),
    (_I, _FOR % "int (*)($, int)", "I<int (*)($, char)>::P a#"),
    (_I, _FOR_SOME % "Y<T, int (*)(@)>", "I<Y<int, int (*)($, int)> >::P a#"),
    (_I, f"{_FOR % 'int (*)($)'} {_FOR_SOME % 'T (*)(@, char)'}", "I<int (*)($, int)>::P a#"),
    (_I, _FOR_SOME % "Y<T[#], int (*)(@)>", "I<Y<int[7], char (*)($)> >::P a#"),
    (_I, _FOR % "int (*)(int, $)", "I<int (*)(char, $)>::P a#"),
    (_I, _FOR % "int (*)(int, $)", "I<int (*)(Unknown#, $)>::P a#"),
    (_I, f"struct S#; {_FOR_SOME % 'Y<S#, int (*)(@)>'}", "I<Y<Unknown#, char (*)($)> >::P a#"),
    (_I, _FOR_SOME % "Y<const T, int (*)(@)>", "I<Y<int, int (*)($)> >::P a#"),
)
# The same where 8 times as many are more than 8 times the work, by what they say and not by how it is looked up.
# Of the lists of nine, 40 have 2.5 pointers each and 320 have 4. In the last one no list that is asked for may be
# one of the 40, while some may be one of the 320: at most one for each.
GROWING = (
    (_I, _FOR % "int (*)(~)", "I<int (*)(~)>::P a#"),
    (_I, _FOR % "int (*)(int, ~)", "I<int (*)(char, ~)>::P a#"),
    (_I, _FOR % "int (*)($, int)", "I<int (*)(Unknown#, $)>::P a#"),
)
