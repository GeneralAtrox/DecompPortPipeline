"""Which registers the arguments of a function are in, as far as its decorated name tells.

Every argument takes one of eight places. Place `n` is register r3 + n, and a floating-point
argument leaves that register unused.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

PLACES = 8
WHOLE, FLOAT, STRUCTURE, NOTHING = "whole", "float", "structure", "nothing"
_STATIC, _MEMBER = frozenset("CDKLST"), frozenset("ABEFIJMNQRUV")
_CONVENTIONS, _QUALIFIERS, _MODIFIERS = frozenset("ABCDEFGHIJKLM"), frozenset("ABCD"), frozenset("EFI")


@dataclass(frozen=True)
class Signature:
    arguments: tuple[str, ...]  # `this` and the place for a structure that is returned count too
    returns: str

    @property
    def registers(self) -> frozenset[int]:
        """The general registers that can hold an argument. A structure can take several places, so
        whatever follows one can be anywhere."""
        if STRUCTURE in self.arguments:
            first = self.arguments.index(STRUCTURE)
            known = self.registers_of(self.arguments[:first])
            return known | frozenset(range(3 + first, 3 + PLACES))
        return self.registers_of(self.arguments)

    @staticmethod
    def registers_of(arguments: tuple[str, ...]) -> frozenset[int]:
        return frozenset(3 + at for at, kind in enumerate(arguments[:PLACES]) if kind != FLOAT)


class _Unreadable(Exception):
    pass


class _Reader:
    def __init__(self, text: str) -> None:
        self.text, self.at = text, 0
        self.types: list[str] = []  # that a digit can repeat

    def take(self, count: int = 1) -> str:
        found = self.text[self.at : self.at + count]
        if len(found) != count:
            raise _Unreadable
        self.at += count
        return found

    def accept(self, wanted: str) -> bool:
        is_next = self.text.startswith(wanted, self.at)
        self.at += len(wanted) * is_next
        return is_next

    def fragment(self) -> None:
        """One part of a qualified name."""
        if self.accept("?$"):
            self.template()
        elif self.accept("?A"):  # an unnamed namespace
            self.until_mark()
        elif self.text.startswith("?", self.at):  # something inside a function
            raise _Unreadable
        elif not self.take().isdigit():
            self.until_mark()

    def until_mark(self) -> None:
        end = self.text.find("@", self.at)
        if end < 0:
            raise _Unreadable
        self.at = end + 1

    def scopes(self) -> None:
        while not self.accept("@"):
            self.fragment()

    def template(self) -> None:
        self.until_mark()
        outer, self.types = self.types, []
        while not self.accept("@"):
            if self.accept("$0"):
                self.number()
            elif not self.accept("X"):
                self.argument()
        self.types = outer

    def number(self) -> None:
        self.accept("?")
        if not self.take().isdigit():
            self.until_mark()

    def argument(self) -> str:
        start = self.at
        kind = self.type()
        if self.at - start > 1 and len(self.types) < 10:
            self.types.append(kind)
        return kind

    def type(self) -> str:
        code = self.take()
        if code.isdigit():
            if int(code) >= len(self.types):
                raise _Unreadable
            return self.types[int(code)]
        if code == "X":
            return NOTHING
        if code in "CDEFGHIJK":
            return WHOLE
        if code in "MNO":
            return FLOAT
        if code == "_":
            self.take()
            return WHOLE
        if code in "ABPQRS":
            self.pointee()
            return WHOLE
        if code in "TUV":
            self.scopes()
            return STRUCTURE
        if code == "W":
            self.take()
            self.scopes()
            return WHOLE
        if code == "?" and self.take() in _QUALIFIERS:
            return self.type()
        raise _Unreadable

    def pointee(self) -> None:
        while self.text[self.at : self.at + 1] in _MODIFIERS and self.text[self.at : self.at + 1]:
            self.at += 1
        code = self.take()
        if code == "6":
            self.signature()
        elif code == "8":
            self.scopes()
            self.take()
            self.signature()
        elif code in _QUALIFIERS:
            if self.accept("Y"):
                for _ in range(int(self.take()) + 1):
                    self.number()
            self.type()
        else:
            raise _Unreadable

    def signature(self) -> Signature:
        if self.take() not in _CONVENTIONS:
            raise _Unreadable
        returns = NOTHING if self.accept("@") else self.type()
        arguments: list[str] = []
        if not self.accept("X"):
            while not self.accept("@"):
                if self.accept("Z"):  # `...`
                    raise _Unreadable
                arguments.append(self.argument())
        if not self.accept("Z"):
            raise _Unreadable
        return Signature(tuple(arguments), returns)


@lru_cache(maxsize=4096)
def signature_of(name: str) -> Signature | None:
    """None for a name that does not tell it: that of a C function, or one that is not read here."""
    if not name.startswith("?"):
        return None
    reader = _Reader(name)
    try:
        reader.take()
        if name.startswith("??") and not name.startswith("??$"):
            reader.take()
            if reader.take() == "_" and reader.take() == "_":
                return None
        else:
            reader.fragment()
        reader.scopes()
        access, before = reader.take(), []
        if access in _MEMBER:
            while reader.take() in _MODIFIERS:
                pass
            before.append(WHOLE)
        elif access not in _STATIC and access != "Y":
            return None
        found = reader.signature()
    except (_Unreadable, ValueError):
        return None
    if reader.at != len(name):
        return None
    if found.returns == STRUCTURE:
        before.append(WHOLE)
    return Signature((*before, *found.arguments), found.returns)
