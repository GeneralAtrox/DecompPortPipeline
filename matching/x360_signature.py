"""Which registers the arguments of a function are in, as far as its decorated name tells.

Every argument takes one of eight places. Place `n` is register r3 + n, and a floating-point
argument leaves that register unused.

A structure is returned in r3, or in vr1, or where the caller says in a place before all others.
Which of these it is depends on its size, on its constructors, and on whether a method returns it:
even `__vector4` has the hidden place there, and where a source has a type of its own by that name.
A name tells none of this, so the registers are those of both ways.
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
    arguments: tuple[str, ...]  # `this` too, but not the place for a structure that is returned
    returns: str

    @property
    def registers(self) -> frozenset[int]:
        """The general registers that can hold an argument. A structure can take several places, so
        whatever follows one can be anywhere."""
        found = self.registers_of(self.arguments)
        return found | self.registers_of((WHOLE, *self.arguments)) if self.returns == STRUCTURE else found

    @staticmethod
    def registers_of(arguments: tuple[str, ...]) -> frozenset[int]:
        first = arguments.index(STRUCTURE) if STRUCTURE in arguments else PLACES
        known = frozenset(3 + at for at, kind in enumerate(arguments[:PLACES]) if kind != FLOAT)
        return known | frozenset(range(3 + first, 3 + PLACES))


class Unreadable(Exception):
    pass


class Reader:
    """Reads a decorated name from the left. What it does not know raises Unreadable."""

    def __init__(self, text: str) -> None:
        self.text, self.at = text, 0
        self.types: list[str] = []  # that a digit can repeat

    def take(self, count: int = 1) -> str:
        found = self.text[self.at : self.at + count]
        if len(found) != count:
            raise Unreadable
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
            raise Unreadable
        elif not self.take().isdigit():
            self.until_mark()

    def until_mark(self) -> None:
        end = self.text.find("@", self.at)
        if end < 0:
            raise Unreadable
        self.at = end + 1

    def scopes(self) -> None:
        while not self.accept("@"):
            self.fragment()

    def template(self) -> None:
        """The name of a template and its arguments. No mark ends the code of an operator."""
        if self.accept("?"):
            if self.take() == "_":
                self.take()
        else:
            self.until_mark()
        self.template_arguments()

    def template_arguments(self) -> None:
        outer, self.types = self.types, []
        while not self.accept("@"):
            if self.accept("$0"):
                self.number()
            elif self.accept("$1") or self.accept("$E"):
                self.symbol()
            elif not self.accept("X"):
                self.argument()
        self.types = outer

    def symbol(self) -> None:
        """The decorated name of a function or a variable, as an argument of a template."""
        if not self.accept("?") or self.text.startswith("?", self.at):
            raise Unreadable
        self.fragment()
        self.scopes()
        if self.text[self.at : self.at + 1] in ("0", "1", "2", "3"):
            self.take()
            self.type()
            self.take()
        else:
            self.function()

    def function(self) -> Signature:
        """What follows the name of a function."""
        access, before = self.take(), []
        if access in _MEMBER:
            while self.take() in _MODIFIERS:
                pass
            before.append(WHOLE)
        elif access not in _STATIC and access != "Y":
            raise Unreadable
        found = self.signature()
        return Signature((*before, *found.arguments), found.returns)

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
                raise Unreadable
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
        raise Unreadable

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
            raise Unreadable

    def signature(self) -> Signature:
        if self.take() not in _CONVENTIONS:
            raise Unreadable
        returns = NOTHING if self.accept("@") else self.type()
        arguments: list[str] = []
        if not self.accept("X"):
            while not self.accept("@"):
                if self.accept("Z"):  # `...`
                    raise Unreadable
                arguments.append(self.argument())
        if not self.accept("Z"):
            raise Unreadable
        return Signature(tuple(arguments), returns)


@lru_cache(maxsize=4096)
def signature_of(name: str) -> Signature | None:
    """None for a name that does not tell it: that of a C function, or one that is not read here."""
    if not name.startswith("?"):
        return None
    reader = Reader(name)
    try:
        reader.take()
        if name.startswith("??") and not name.startswith("??$"):
            reader.take()
            if reader.take() == "_" and reader.take() == "_":
                return None
        else:
            reader.fragment()
        reader.scopes()
        found = reader.function()
    except (Unreadable, ValueError):
        return None
    return found if reader.at == len(name) else None
