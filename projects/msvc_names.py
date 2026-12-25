"""How a function takes its arguments, and how many bytes of them on the stack, as its Visual C++ name says.

The way stands right behind the name's scope. The types of the arguments behind it, and those that the
scope of a template names, may be functions with a way of their own, so the name is read from its start.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from itertools import product
from typing import NamedTuple

CDECL, PASCAL, THISCALL, STDCALL, FASTCALL = "cdecl", "pascal", "thiscall", "stdcall", "fastcall"
_CONVENTIONS = dict(zip("ABCDEFGHIJ", (each for each in (CDECL, PASCAL, THISCALL, STDCALL, FASTCALL) for _ in "12")))
_QUALIFIERS = r"[EFGHI]*[A-D]"  # of what a member function or a pointer is given
_NUMBER = r"\??(?:\d|[A-P]+@)"
# What the compiler calls for numbers of 64 bits. The names do not tell that the first ones take 16 bytes off
# the stack. The others are given theirs in registers.
_LONG_MATHS = re.compile(r"__a(?:ll|ull)(?:mul|div|rem|dvrm)")
_LONG_SHIFTS = re.compile(r"__a(?:ll|ull)sh[lr]")
_DIVIDES = re.compile(r"__adj_f\w+")  # around a fault of a processor, in ways of their own
# A variable that is a `float` or a `double`, or a row of these or a pointer to some.
_FLOATS = re.compile(rf".*@[0-4]([PQ][AB](?:Y{_NUMBER}+)?)?[MNO][A-D]", re.DOTALL)
_IN_REGISTERS = 2  # so many arguments of a `__fastcall` function are, `this` among them


class _UnreadableError(Exception):
    """A name of a kind that is not known here."""


class _Type(NamedTuple):
    """`size` is what one takes on the stack, or None if its name does not tell. A small whole number `fits` into
    a register, as addresses do. An `is_object` is a class or a union itself. `width` are the bytes of registers
    that it has where a function gives it back, which a `float` is not in."""

    size: int | None = None
    fits: bool = False
    is_object: bool = False
    width: int = 4
    is_address: bool = False
    is_float: bool = False


class Returned(NamedTuple):
    """How many bytes a function gives back at most, of which the first 4 are in `eax` and the others in `edx`: that is
    where a small object is, and what a name does not tell may be one. `is_address`: they may be meant for one.
    `is_float`: it may give back a `float` or a `double`, which is in none of these."""

    size: int = 8
    is_address: bool = True
    is_float: bool = True


_WORD, _UNKNOWN, _ADDRESS = _Type(4, True), _Type(), _Type(4, True, is_address=True)
_FLOAT, _DOUBLE = _Type(4, is_float=True), _Type(8, is_float=True)
_PLAIN = {**dict.fromkeys("CDEFGHIJK", _WORD), "M": _FLOAT, "N": _DOUBLE, "O": _DOUBLE, "X": _Type(0)}
_PLAIN |= {**dict.fromkeys(("_N", "_W", "_S", "_U", "_Q", "$$T"), _WORD), "_J": _Type(8), "_K": _Type(8)}
_WIDTHS = {**dict.fromkeys("XMNO", 0), "_J": 8, "_K": 8}
_WIDTHS |= {**dict.fromkeys(("C", "D", "E", "_N"), 1), **dict.fromkeys(("F", "G", "_W"), 2)}
_BYTES = {**_WIDTHS, "M": 4, "N": 8, "O": 8}  # of a variable in memory, but for those that have 4
_PLAIN |= {name: _PLAIN[name]._replace(width=width) for name, width in _WIDTHS.items()}


@dataclass(frozen=True, slots=True)
class _Function:
    """What a function's name says. `given` is None if it does not tell all of the arguments."""

    kind: str
    is_member: bool  # with a `this`
    result: _Type
    given: tuple[_Type, ...] | None

    def given_in(self, how: str, *, is_constructor: bool) -> Iterator[tuple[int | None, int]]:
        """(how many bytes of arguments may be on the stack, in how many registers others are). A constructor is
        told whether it has to make the bases that are `virtual`, if there are any. Where an object goes that is
        given back is told by a hidden address, but for small ones of functions that are no members."""
        if self.given is None:
            yield None, _IN_REGISTERS
            return
        hidden = [()] if not self.result.is_object else [(_WORD,)] if self.is_member else [(), (_WORD,)]
        for flags, places in product([(), (_WORD,)] if is_constructor else [()], hidden):
            left = most = (_IN_REGISTERS if how == FASTCALL else 1 if how == THISCALL else 0)
            found = 0
            this = (_WORD,) if self.is_member else ()
            for number, one in enumerate((*this, *places, *self.given, *flags)):
                if one.fits and left and (how == FASTCALL or this and not number):
                    left -= 1
                elif one.size is None:
                    yield None, most
                    return
                else:
                    found += one.size
            yield found, most - left


class _Reader:
    def __init__(self, text: str) -> None:
        self._text, self._at = text, 0
        self._seen: list[_Type] = []  # the arguments that a digit may stand for

    def _has(self, pattern: str) -> str | None:
        """What stands next, if it is of this kind. It is then read."""
        found = re.compile(pattern, re.DOTALL).match(self._text, self._at)
        if found is None:
            return None
        self._at = found.end()
        return found[0]

    def _take(self, pattern: str) -> str:
        found = self._has(pattern)
        if found is None:
            raise _UnreadableError(f"{self._text}: {pattern} at {self._at}")
        return found

    # --- names -----------------------------------------------------------------------------------

    def numbers(self) -> None:
        """Reads the name of an array of numbers. That of a pointer to some is the same."""
        self._take(r"\?")
        self._qualified()
        self._take(rf"[0-4][PQ]{_QUALIFIERS}")
        for _ in range(self._count()) if self._has("Y") else ():
            self._take(_NUMBER)
        self._take(rf"(?:[C-KMN]|_[JKNW]){_QUALIFIERS}\Z")

    def function(self) -> _Function:
        """What the name of a function says, if nothing in it is left unread."""
        self._take(r"\?")
        self._qualified()
        kind, is_member = self._kind()
        result, given = self._signature()
        self._take(r"\Z")
        return _Function(kind, is_member, result, given)

    def _qualified(self) -> None:
        self._name()
        while not self._has("@"):
            if self._has(rf"\?{_NUMBER}(?=\?)"):  # what is within a function
                self._take(r"\?")
                self._symbol()
            elif not self._has(r"\?(?!\$)[^@]*@"):  # an unnamed namespace, whose path may have spaces
                self._name()

    def _name(self) -> None:
        if self._has(r"\?\$"):
            self._name()
            outer, self._seen = self._seen, []
            while not self._has("@"):
                self._argument()
            self._seen = outer
        elif self._has(r"\?__[EF](?=\?)"):  # what sets up a variable that a class has, or clears it away
            self._symbol()
            self._take("@")
        elif self._has(r"\?__[EFK]"):  # the same for any other, or an operator behind a literal
            self._take(r"[^@?]+@")
        elif self._has(r"\?__[A-DG-JLM]"):
            return
        elif not self._has(r"\d|\?(?:_[A-BD-QS-Z\d]|[A-Z\d])"):  # one from before, or an operator
            self._take(r"[^@?]+@")

    def _symbol(self) -> None:
        """A whole name, of a function or a variable."""
        self._take(r"\?")
        self._qualified()
        if self._has("[0-4]"):
            self._type()
            self._take(_QUALIFIERS)
        else:
            self._kind()
            self._signature()
        self._seen = [_UNKNOWN] * 10  # which of them a digit behind it stands for is not known here

    def _kind(self) -> tuple[str, bool]:
        """(the letter of how a function takes its arguments, whether it has a `this`)"""
        is_member = True
        self._has(r"\$\$J\d")
        if self._has(r"\$[0-5]"):  # by a table, for a base class that is `virtual`
            self._take(_NUMBER * 2 + _QUALIFIERS)
        elif self._has("[YZ]"):
            is_member = False
        else:
            place = (ord(self._take("[A-X]")) - ord("A")) % 8
            if place in (6, 7):  # by a table, for another base class
                self._take(_NUMBER)
            if is_member := place not in (2, 3):  # `static` members have no `this`
                self._take(_QUALIFIERS)
        return self._take("[A-Z]"), is_member

    def row(self) -> tuple[list[int], int | str]:
        """(how many elements each row in an array has, the bytes of one of these or its class) of a variable. A pointer to
        some has the same name."""
        self._take(r"\?")
        self._qualified()
        self._take(rf"[0-4][PQ]{_QUALIFIERS}")
        rows = [self._count() for _ in range(self._count())] if self._has("Y") else []
        if self._has("[TUV]"):
            start = self._at
            self._qualified()
            return rows, "::".join(reversed(self._text[start : self._at].strip("@").split("@")))
        kind = self._take(r"[C-KMNO]|_[JKNW]|[PQ]|W[0-7]")
        return rows, _BYTES.get(kind, 4)

    # --- types -----------------------------------------------------------------------------------

    def _signature(self) -> tuple[_Type, tuple[_Type, ...] | None]:
        """(what a function gives back, its arguments or None if it takes any number of them)"""
        result = _ADDRESS if self._has("@") else self._type()  # a constructor gives back its object's address
        given: list[_Type] | None = []
        if not self._has("X"):
            while (end := self._has("[@Z]")) is None:
                start = self._at
                given.append(self._type())
                if self._at - start > 1 and len(self._seen) < 10:
                    self._seen.append(given[-1])
            given = given if end == "@" else None
        self._take("Z|_E")
        return result, None if given is None else tuple(given)

    def _argument(self) -> None:
        """One of a template's."""
        if self._has(r"\$1"):
            self._symbol()
        elif not self._has(rf"\$0{_NUMBER}|\$\$\$?[VZ]"):
            self._type()

    def _type(self) -> _Type:
        if digit := self._has(r"\d"):
            return self._seen[int(digit)] if int(digit) < len(self._seen) else _UNKNOWN
        if name := self._has(r"[C-KM-OX]|_[A-Z]|\$\$T"):
            return _PLAIN.get(name, _UNKNOWN)
        if self._has("[TUV]"):
            self._qualified()
            return _Type(is_object=True)
        if self._has("W[0-7]"):
            self._qualified()
            return _WORD
        if self._has(rf"\?{_QUALIFIERS}|\$\$C{_QUALIFIERS}|\$\$B"):
            return self._type()
        if self._has("Y"):
            for _ in range(self._count()):
                self._take(_NUMBER)
            self._type()
            return _UNKNOWN
        if self._has(r"\$\$A6"):
            self._function_type()
            return _UNKNOWN
        self._take(r"[ABP-S]|\$\$[QR]")
        return self._pointed()

    def _count(self) -> int:
        """How many numbers there are of an array."""
        count = self._take(_NUMBER)
        if count.startswith("?"):
            raise _UnreadableError(f"{self._text}: an array of {count} sizes")
        return int(count) + 1 if count.isdigit() else int(count[:-1].translate(_DIGITS), 16)

    def _pointed(self) -> _Type:
        """An address, but for one of a member, which has a size that only its class tells."""
        if self._has("[EFI]*6"):
            self._function_type()
        elif self._has("[EFI]*8"):
            self._qualified()
            self._take(_QUALIFIERS)
            self._function_type()
            return _UNKNOWN
        else:
            is_member = bool(self._has("[EFI]*[Q-T]"))
            if is_member:
                self._qualified()
            else:
                self._take("[EFI]*[A-D]")
            self._type()
            return _UNKNOWN if is_member else _ADDRESS
        return _ADDRESS

    def _function_type(self) -> None:
        self._take("[A-Z]")
        self._signature()


_DIGITS = str.maketrans("ABCDEFGHIJKLMNOP", "0123456789abcdef")


@lru_cache(maxsize=65536)
def _read(name: str) -> _Function | None:
    """What a C++ name says of a function. None for all others."""
    try:
        return _Reader(name.removeprefix("__imp_")).function()
    except (_UnreadableError, RecursionError):
        return None


@lru_cache(maxsize=65536)
def convention(name: str) -> str | None:
    """How a function takes its arguments, or None if its name does not tell. Of C functions only
    `__stdcall` and `__fastcall` ones have a name of their own."""
    name = name.removeprefix("__imp_")
    if not name.startswith("?"):
        sized = re.fullmatch(r"([_@])[^@]+(@\d+)?", name)
        if sized is None or sized[1] == "@" and not sized[2] or _DIVIDES.fullmatch(name):
            return None
        if _LONG_MATHS.fullmatch(name):
            return STDCALL
        return (FASTCALL if sized[1] == "@" else STDCALL) if sized[2] else CDECL
    found = _read(name)
    return _CONVENTIONS.get(found.kind) if found else None


@lru_cache(maxsize=65536)
def stack_bytes(name: str) -> tuple[int, ...]:
    """How many bytes of arguments a function is given on the stack: each number that its name allows, or
    nothing if it does not tell."""
    name, how = name.removeprefix("__imp_"), convention(name)
    if name.startswith("?"):
        found = _read(name) if how else None
        given = found.given_in(how, is_constructor=name.startswith("??0")) if found else [(None, 0)]
        sizes = {size for size, _ in given}
        return () if None in sizes else tuple(sorted(sizes))
    if _LONG_MATHS.fullmatch(name):
        return (16,)
    # That of a `__fastcall` function counts those in registers too, and does not tell which are.
    sized = re.fullmatch(r"_[^@]+@(\d+)|@[^@]+@(0)", name)
    return (int(sized[1] or 0),) if sized else ()


@lru_cache(maxsize=65536)
def registers_given(name: str) -> int:
    """In how many of `ecx` and `edx` a function is given anything, at most."""
    name, how = name.removeprefix("__imp_"), convention(name)
    if how != FASTCALL:
        return _IN_REGISTERS if how is None else int(how == THISCALL)
    if not name.startswith("?"):
        return min(int(name.rpartition("@")[2]) // 4, _IN_REGISTERS)
    return max(used for _, used in _read(name).given_in(how, is_constructor=name.startswith("??0")))


@lru_cache(maxsize=65536)
def is_of_numbers(name: str) -> bool:
    """Whether a variable is an array of numbers by its name, or a pointer to some."""
    try:
        _Reader(name).numbers()
    except (_UnreadableError, RecursionError):
        return False
    return True


@lru_cache(maxsize=65536)
def row_of(name: str) -> tuple[list[int], int | str] | None:
    """(how many elements each row in an array has, the bytes of one of these or the class that it is) as the name of a
    variable says, or None if it does not."""
    try:
        return _Reader(name).row()
    except (_UnreadableError, RecursionError):
        return None


def may_be_address(name: str, *, is_row: bool) -> bool:
    """Whether what is read of a variable may be an address by its name: anything but a `float` or a `double`, a
    constant or one of a row of these. A pointer to some has the same name as a row, and is only told from it by what is
    read: `is_row`."""
    if name.startswith("__real@"):
        return False
    found = _FLOATS.fullmatch(name)
    return found is None or bool(found[1]) and not is_row


def is_of_floats(name: str) -> bool:
    """Whether a variable is a pointer to some `float` or `double` by its name, or a row of these."""
    found = _FLOATS.fullmatch(name)
    return found is not None and bool(found[1])


def returned_by(name: str) -> Returned:
    found = _read(name) if name.startswith("?") else None
    if found is None or found.result.size is None:
        return Returned(is_float=found is None)
    return Returned(found.result.width, found.result.is_address, found.result.is_float)


def is_long_shift(name: str) -> bool:
    """Whether a function moves a number of 64 bits, which it takes in `eax` and `edx`, by `cl`."""
    return _LONG_SHIFTS.fullmatch(name) is not None


def is_long_maths(name: str) -> bool:
    """Whether a function multiplies or divides two numbers of 64 bits."""
    return _LONG_MATHS.fullmatch(name) is not None
