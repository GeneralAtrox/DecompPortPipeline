"""How a function takes its arguments, as its Visual C++ name says.

That stands right behind the name's scope. The types of the arguments behind it, and those that the scope
of a template names, may be functions with a way of their own, so the name is read from its start.
"""
from __future__ import annotations

import re
from functools import lru_cache

CDECL, PASCAL, THISCALL, STDCALL, FASTCALL = "cdecl", "pascal", "thiscall", "stdcall", "fastcall"
_CONVENTIONS = dict(zip("ABCDEFGHIJ", (each for each in (CDECL, PASCAL, THISCALL, STDCALL, FASTCALL) for _ in "12")))
_QUALIFIERS = r"[EFGHI]*[A-D]"  # of what a member function or a pointer is given
_NUMBER = r"\??(?:\d|[A-P]+@)"


class _UnreadableError(Exception):
    """A name of a kind that is not known here."""


class _Reader:
    def __init__(self, text: str) -> None:
        self._text, self._at = text, 0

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

    def function(self) -> str:
        """The letter of how a function takes its arguments, if nothing in its name is left unread."""
        self._take(r"\?")
        self._qualified()
        kind = self._kind()
        self._signature()
        self._take(r"\Z")
        return kind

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
            while not self._has("@"):
                self._argument()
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

    def _kind(self) -> str:
        self._has(r"\$\$J\d")
        if self._has(r"\$[0-5]"):  # by a table, for a base class that is `virtual`
            self._take(_NUMBER * 2 + _QUALIFIERS)
        elif not self._has("[YZ]"):
            place = (ord(self._take("[A-X]")) - ord("A")) % 8
            if place in (6, 7):  # by a table, for another base class
                self._take(_NUMBER)
            if place not in (2, 3):  # `static` members have no `this`
                self._take(_QUALIFIERS)
        return self._take("[A-Z]")

    # --- types -----------------------------------------------------------------------------------

    def _signature(self) -> None:
        if not self._has("@"):  # what a constructor gives
            self._type()
        if not self._has("X"):
            while not self._has("[@Z]"):
                self._type()
        self._take("Z|_E")

    def _argument(self) -> None:
        """One of a template's."""
        if self._has(r"\$1"):
            self._symbol()
        elif not self._has(rf"\$0{_NUMBER}|\$\$\$?[VZ]"):
            self._type()

    def _type(self) -> None:
        if self._has(r"[\dC-KM-OX]|_[A-Z]|\$\$T"):
            return
        if self._has("[TUV]|W[0-7]"):
            self._qualified()
        elif self._has(rf"\?{_QUALIFIERS}|\$\$C{_QUALIFIERS}|\$\$B"):
            self._type()
        elif self._has("Y"):
            count = self._take(_NUMBER)
            size = int(count) + 1 if count.isdigit() else int(count[:-1].translate(_DIGITS), 16)
            self._take(_NUMBER * size)
            self._type()
        elif self._has(r"\$\$A6"):
            self._function_type()
        else:
            self._take(r"[ABP-S]|\$\$[QR]")
            self._pointed()

    def _pointed(self) -> None:
        if self._has("[EFI]*6"):
            self._function_type()
        elif self._has("[EFI]*8"):
            self._qualified()
            self._take(_QUALIFIERS)
            self._function_type()
        else:
            if self._has("[EFI]*[Q-T]"):  # to a member
                self._qualified()
            else:
                self._take("[EFI]*[A-D]")
            self._type()

    def _function_type(self) -> None:
        self._take("[A-Z]")
        self._signature()


_DIGITS = str.maketrans("ABCDEFGHIJKLMNOP", "0123456789abcdef")


@lru_cache(maxsize=65536)
def convention(name: str) -> str | None:
    """How a function takes its arguments, or None if its name does not tell. Of C functions only
    `__stdcall` and `__fastcall` ones have a name of their own."""
    name = name.removeprefix("__imp_")
    if not name.startswith("?"):
        sized = re.fullmatch(r"([_@]?)[^@]+(@\d+)?", name)
        if sized is None or sized[1] == "@" and not sized[2]:
            return None
        return (FASTCALL if sized[1] == "@" else STDCALL) if sized[2] else CDECL
    try:
        return _CONVENTIONS.get(_Reader(name).function())
    except (_UnreadableError, RecursionError):
        return None
