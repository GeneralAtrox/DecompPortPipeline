"""What a decorated symbol of MSVC or CodeWarrior says of its function beside the qualified name: the
parameters, a `const` behind them, and the arguments of its templates. By that `overloads` tells which
of several functions of one name in a source is the symbol's own.

A type is a word such as `int`, or a tuple: ("P", type) a pointer, ("R", type) a reference, ("Q",
"const", type) with its qualifiers, ("A", length, type) an array, ("F", result, parameters) a
function, see `function`, ("N", 5) a number, or ("N", None) if it isn't known which, ("M", class, type) a pointer
to a member of a class, ("C", names) a class or an enumeration, each name with the arguments of its template or None.
None is a type that can't be read. ("?", names) is one that a text names, and of which it does not tell what it is.
Of a parameter of a template it tells that it is one: ("?", names, path) for a type and ("N", None, names, path,
is_whole) for a number, see `open_types.parameter`. `path` is the class that has the parameter, empty for one that
is ahead of a function, and a number `is_whole` where it is an argument that no kind of parameter changes.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import NamedTuple

from core.cxx.symbol_scopes import (
    _mwcc_split, _over_arguments, _Reader, _Unreadable, operator_name, symbol_names,
)  # fmt: skip

Type = str | tuple | None
Arguments = tuple[Type, ...]
UNTOLD = "?", ((None, None),)  # any type, of which not even a name is told
_MSVC_BASIC = dict(zip(
    "C D E F G H I J K M N O X _N _J _K _W".split(),
    "signed char,char,unsigned char,short,unsigned short,int,unsigned int,long,unsigned long,float,"
    "double,long double,void,bool,long long,unsigned long long,wchar_t".split(","),
))  # fmt: skip
_MWCC_BASIC = dict(zip(
    "Sc c Uc s Us i Ui l Ul f d r v b x Ux w e".split(),
    "signed char,char,unsigned char,short,unsigned short,int,unsigned int,long,unsigned long,float,"
    "double,long double,void,bool,long long,unsigned long long,wchar_t,...".split(","),
))  # fmt: skip
_QUALIFIERS = {"A": (), "B": ("const",), "C": ("volatile",), "D": ("const", "volatile")}
_POINTERS = dict(zip("PQRS", _QUALIFIERS.values()))
_MEMBERS = dict(zip("QRST", _QUALIFIERS.values()))


class Signature(NamedTuple):
    """`names` are those of the scopes and the function, each with the arguments of its template or
    None. `parameters` is None where they can't be told, and `result` is that of a conversion. Only
    a function in a text has `owners`, see `Types.owners`, and may be declared by a type alone. `is_instance`
    is of the function itself, not of its class, and None if that is not said, as MSVC 6.5 never does. `cv`
    are the qualifiers behind the parameters, those of what `this` is a pointer to."""

    names: tuple[tuple[str, tuple | None], ...] = ()
    parameters: tuple[Type, ...] | None = None
    cv: frozenset[str] = frozenset()
    is_instance: bool | None = False
    result: Type = None
    owners: frozenset[tuple[tuple[str | None, tuple | None, bool], ...]] = frozenset()
    is_typed: bool = False


def _unqualified(one: Type) -> Type:
    return one[2] if one[0] == "Q" else one


def is_free_of_cv(one: Type) -> bool:
    """Whether a type is a reference or a function, which has no qualifiers in C++98, whatever is written."""
    return one is not None and _unqualified(one)[0] in ("F", "R")


def qualified(words: tuple[str, ...], inner: Type, is_told: bool = False) -> Type:
    """The type with more qualifiers. Those of an array and of what it holds are the same. A reference takes none
    (C++98 8.3.2/1), but where it `is_told` to: CodeWarrior keeps that of a `const T` for it."""
    if inner is None or not words or _unqualified(inner)[0] == "R" and not is_told:
        return inner
    if inner[0] == "Q":
        words, inner = (*words, *inner[1].split()), inner[2]
    return "Q", " ".join(sorted(set(words))), inner


def array(length: int | None, inner: Type) -> Type:
    if inner is not None and inner[0] == "Q":
        return "Q", inner[1], ("A", length, inner[2])
    return "A", length, inner


def without_member_cv(one: Type) -> Type:
    """What CodeWarrior GC 2.6 has for the pointer to a member that a function takes: no qualifiers at the end of
    all pointers and arrays, so that `f(const int S::*)` and `f(int S::*)` are one function."""
    return _without_last_cv(one) if one is not None and one[0] == "M" else one


def _without_last_cv(one: Type) -> Type:
    bare = one if one is None else _unqualified(one)
    if bare is None or bare[0] not in ("?", "A", "M", "P"):
        return bare
    if bare[0] == "?":  # what it is tells which qualifiers there are
        return UNTOLD
    inner = *bare[:-1], _without_last_cv(bare[-1])
    return (*one[:2], inner) if one[0] == "Q" and bare[0] != "A" else inner


def function(result: Type, counted: Arguments | None, written: Arguments | None) -> Type:
    """The type of a function that takes what is `written`, of which only what is `counted` tells it from others.
    That stands ahead, and the other behind it if it is not the same, for the parameters of templates in it."""
    return ("F", result, counted) if counted == written else ("F", result, counted, written)


def taken(one: Type) -> Arguments | None:
    """What a function is written to take."""
    return one[-1] if len(one) > 3 else one[2]


def of_codewarrior(result: Type, some: Arguments, is_symbol: bool = False) -> Type:
    """The type of a function in another one. For CodeWarrior GC 2.6 `void (int S::*)` and `void (const int S::*)`
    are one, but a `T` in what these take is what is written. The symbol of both is the same: it doesn't tell that."""
    counted = tuple(
        one if one is None or one[0] not in ("M", "Q") else unchained(one) if one[0] == "M" or one[2][0] == "M"
        else as_parameter(one) for one in some
    )  # fmt: skip
    return function(result, counted, (*map(_with_any_cv, some),) if is_symbol else some)


def unchained(one: Type) -> Type:
    """A type without the qualifiers of all pointers and arrays, and of what these lead to."""
    bare = one if one is None else _unqualified(one)
    if bare is None or bare[0] not in ("A", "M", "P"):
        return UNTOLD if bare is not None and bare[0] == "?" else bare
    return *bare[:-1], unchained(bare[-1])


def _with_any_cv(one: Type) -> Type:
    """What a function takes, where that which a pointer to a member leads to may have more qualifiers."""
    return _open_ended(one) if one is not None and one[0] == "M" else one


def _open_ended(one: Type) -> Type:
    bare = one if one is None else _unqualified(one)
    if bare is None or bare[0] not in ("A", "M", "P"):
        return UNTOLD
    inner = *bare[:-1], _open_ended(bare[-1])
    return (*one[:2], inner) if one[0] == "Q" else inner


def as_parameter(one: Type) -> Type:
    """What a function takes where it is written so: no qualifiers of its own, no array and no function. A
    pointer to a `const Fn` is what CodeWarrior makes of one."""
    if one is not None and one[0] == "Q":
        if one[2][0] == "A":
            return "P", qualified(tuple(one[1].split()), one[2][2], True)
        one = one if one[2][0] == "F" else one[2]
    if one is not None and one[0] == "A":
        return "P", one[2]
    return ("P", one) if one is not None and _unqualified(one)[0] == "F" else one


# --- MSVC -------------------------------------------------------------------------------------


class _Named(str):
    """A name with the arguments of its template."""

    arguments: tuple | None = None


class _Typed(_Reader):
    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.types: list[Type] = []  # a type that was there before is only a digit

    def _template(self) -> str:
        outer, self.known, self.types = (self.known, self.types), [], []
        name, found = _Named(self._own_name()), []
        while not self._takes("@"):
            found.append(self._type())  # no digit stands for one of these
        name.arguments = tuple(found)
        self.known, self.types = [*outer[0], name], outer[1]
        return name

    def _kept(self) -> Type:
        start, found = self.at, self._type()
        if self.at - start > 1:
            self.types.append(found)
        return found

    def _type(self) -> Type:
        start, code = self.at, self._next()
        if code.isdigit():
            if int(code) >= len(self.types):
                raise _Unreadable(self.text)
            return self.types[int(code)]
        code += self._next() if code == "_" else ""
        if code in _MSVC_BASIC:
            return _MSVC_BASIC[code]
        if code in tuple("TUV") or code == "W" and self._next():
            return "C", _names(self._scopes())
        if code in tuple("AB"):
            return "R", self._pointed()
        if code in _POINTERS:
            return qualified(_POINTERS[code], self._member() or ("P", self._pointed()))
        if code == "?":
            return qualified(_QUALIFIERS.get(self._next(), ()), self._type())
        if code == "Y":
            lengths = [self._value() for _ in range(self._value() or 0)]
            inner = self._type()
            for length in reversed(lengths):
                inner = array(length, inner)
            return inner
        if code == "$" and self._takes("0"):
            return "N", self._value()
        if code == "$" and self._takes("$C"):
            return qualified(self._qualifiers(), self._type())
        if code == "$" and self._takes("$B"):  # an array, among the arguments of a template
            return self._type()
        if code == "$" and self._takes("$A"):  # a function there
            return self._pointed()
        raise _Unreadable(self.text[start:])

    def _value(self) -> int:
        sign, code, value = -1 if self._takes("?") else 1, self._next(), 0
        if code.isdigit():
            return sign * (int(code) + 1)
        while code != "@":
            if not "A" <= code <= "P":
                raise _Unreadable(self.text)
            value, code = value * 16 + ord(code) - ord("A"), self._next()
        return sign * value

    def _qualifiers(self) -> tuple[str, ...]:
        if (code := self._next()) not in _QUALIFIERS:
            raise _Unreadable(self.text)
        return _QUALIFIERS[code]

    def _skip_wide(self) -> None:
        while self.text[self.at : self.at + 1] in ("E", "F", "I"):  # of 64-bit pointers
            self.at += 1

    def _member(self) -> Type:
        """A pointer to a member, or None if it is one to anything else."""
        self._skip_wide()
        code = self.text[self.at : self.at + 1]
        if code not in _MEMBERS and (code != "8" or self.text[self.at : self.at + 3] == "8@@"):
            return None
        self.at += 1
        owner = "C", _names(self._scopes())
        if code in _MEMBERS:
            return "M", owner, qualified(_MEMBERS[code], self._type())
        self._skip_wide()
        words = self._qualifiers()
        return "M", owner, qualified(words, ("F", *self._function()))

    def _pointed(self) -> Type:
        self._skip_wide()
        if self._takes("6"):
            return "F", *self._function()
        if self._takes("8@@"):  # with a `const` behind it, and of no class
            self._next()
            return "F", *self._function()
        return qualified(self._qualifiers(), self._type())

    def _function(self) -> tuple[Type, tuple[Type, ...]]:
        self._next()  # how it is called
        result, found = None if self._takes("@") else self._type(), []
        if not self._takes("X"):
            while not self._takes("@"):
                if self._takes("Z"):
                    found.append("...")
                    break
                found.append(self._kept())
        self._takes("Z")
        return result, tuple(found)

    def signature(self) -> Signature:
        names = _names(self.name().path)
        kind = self._next()
        if not "A" <= kind <= "Y" or kind < "Y" and (ord(kind) - ord("A")) % 8 > 5:
            raise _Unreadable(self.text)
        cv: tuple[str, ...] = ()
        if kind < "Y" and (ord(kind) - ord("A")) % 8 not in (2, 3):  # neither free nor `static`
            self._skip_wide()
            cv = self._qualifiers()
        result, parameters = self._function()
        return Signature(names, parameters, frozenset(cv), names[-1][1] is not None or None, result)


def _names(path: tuple[str | None, ...]) -> tuple[tuple[str, tuple | None], ...]:
    return tuple((str(one or ""), getattr(one, "arguments", None)) for one in path)


# --- CodeWarrior ------------------------------------------------------------------------------


class _Short:
    """Reads the types behind the name of a function: `PCci` is `const char*, int`."""

    def __init__(self, text: str) -> None:
        self.text, self.at = text, 0

    def _matches(self, pattern: str) -> re.Match[str] | None:
        found = re.compile(pattern).match(self.text, self.at)
        self.at = found.end() if found else self.at
        return found

    def type(self) -> Type:
        if found := self._matches(r"[SU]?[a-z]"):
            if found[0] not in _MWCC_BASIC:
                raise _Unreadable(self.text)
            return _MWCC_BASIC[found[0]]
        if found := self._matches("[CV]"):
            return qualified(("const" if found[0] == "C" else "volatile",), self.type(), True)
        if found := self._matches("[PR]"):
            return found[0], self.type()
        if found := self._matches(r"A(\d+)_"):
            return array(int(found[1]), self.type())
        if self._matches("F"):
            parameters = self.parameters()
            return of_codewarrior(self.type() if self._matches("_") else None, parameters, True)
        if self._matches("M"):  # to a member, and of a function with what `Parts.hidden` tells
            return "M", ("C", self.names()), self.type()
        return "C", self.names()

    def parameters(self) -> tuple[Type, ...]:
        found: list[Type] = []
        while self.at < len(self.text) and self.text[self.at] != "_":
            found.append(as_parameter(self.type()))
        return () if found == ["void"] else tuple(found)

    def names(self) -> tuple[tuple[str, tuple | None], ...]:
        many = self._matches(r"Q(\d)")
        found = []
        for _ in range(int(many[1]) if many else 1):
            size = self._matches(r"\d+")
            if not size or self.at + int(size[0]) > len(self.text):
                raise _Unreadable(self.text)
            word = self.text[self.at : self.at + int(size[0])]
            self.at += int(size[0])
            found.append(_with_arguments("" if word.startswith("@unnamed@") else word))
        return tuple(found)


def _with_arguments(word: str) -> tuple[str, tuple | None]:
    """`X<i,5>` as its name and its arguments."""
    name, sign, rest = word.partition("<")
    if not sign or not rest.endswith(">"):
        return name.partition("$")[0], None
    found, start, at = [], 0, 0
    rest = f"{rest[:-1]},"
    while at < len(rest):
        if rest[at] == "<":
            at = _over_arguments(rest, at)
            continue
        if rest[at] == ",":
            found.append(_argument(rest[start:at]))
            start = at + 1
        at += 1
    return name, tuple(found)


def _argument(text: str) -> Type:
    if re.fullmatch(r"-?\d+", text):
        return "N", int(text)
    try:
        reader = _Short(text)
        found = reader.type()
        return found if reader.at == len(text) else None
    except _Unreadable:
        return None


def _mwcc_conversion(text: str) -> tuple[tuple[str, tuple | None], Type]:
    """The name of a conversion with its own arguments, and what it gives, which is ahead of these: `__op4X<i>` is
    no instance, and gives an `X<int>`, as the instance `__op4X<i><i>` does."""
    reader = _Short(text)
    reader.at = len("__op")
    try:
        result = reader.type()
    except _Unreadable:
        return (text, None), None
    return (text[: reader.at], _with_arguments(text[reader.at :])[1]), result


def _mwcc_signature(symbol: str) -> Signature | None:
    if not (split := _mwcc_split(symbol)):
        return None
    at, scopes, rest = split
    is_conversion = scopes and symbol.startswith("__op") and symbol_names(symbol)[0].path[-1] == operator_name("")
    own, result = _mwcc_conversion(symbol[:at]) if is_conversion else (_with_arguments(symbol[:at]), None)
    reader = _Short(symbol[at + 2 :])
    names = (*(reader.names() if scopes else ()), own)
    head = reader._matches("(C?)(V?)F")
    if not head:
        return None
    cv = frozenset(word for word, sign in zip(("const", "volatile"), head.groups()) if sign)
    return Signature(names, reader.parameters(), cv, own[1] is not None, result)


@lru_cache(maxsize=256)
def symbol_signature(symbol: str) -> Signature | None:
    """What the symbol says of its function, or None if it says nothing, as that of one in C."""
    symbol = re.sub(r"#\d+$", "", symbol)
    try:
        return _Typed(symbol).signature() if symbol.startswith("?") else _mwcc_signature(symbol)
    except (_Unreadable, RecursionError):
        return None
