"""What one element of a variable is, and of which rows, as the Visual C++ name of the variable says: that of a `static` one
of a function has no other record. Classes are spelled as the type records of MSVC 5 and 6 do (`Box<char const *>`).
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import NamedTuple

from projects.msvc_names import BYTES, NUMBER, QUALIFIERS, NameReader, UnreadableError

_SPELLED = {
    "C": "signed char", "D": "char", "E": "unsigned char", "F": "short", "G": "unsigned short", "H": "int",
    "I": "unsigned int", "J": "long", "K": "unsigned long", "M": "float", "N": "double", "O": "long double", "X": "void",
    "_J": "__int64", "_K": "unsigned __int64", "_N": "bool",
}  # fmt: skip
# The function that a variable is one of. A constructor, an operator and one of a template have no such name.
_WITHIN = re.compile(rf"\?\w+@\?{NUMBER}\?\?(\w+)@")


class Held(NamedTuple):
    """A class, or a pointer to a member of one."""

    name: str
    is_pointer: bool = False
    is_function: bool = False


class _ElementReader(NameReader):
    def row(self) -> tuple[list[int], int | Held]:
        """A pointer to an element has the same name as a row of them."""
        self.take(r"\?")
        self.qualified()
        self.take(rf"[0-4][PQ]{QUALIFIERS}")
        rows = [self.count() for _ in range(self.count())] if self.has("Y") else []
        if self.has("[TUV]"):
            return rows, Held(self._class([]))
        if kind := self.has("[P-S][EFI]*[8Q-T]"):
            return rows, Held(self._class([]), True, kind[-1] == "8")
        return rows, BYTES.get(self.take(r"[C-KMNO]|_[JKNW]|[PQ]|W[0-7]"), 4)

    def _class(self, seen: list[str]) -> str:
        """The name of a class with its scope. A digit stands for one of the names `seen` in the same template."""
        parts = []
        while not self.has("@"):
            if digit := self.has(r"\d"):
                if int(digit) >= len(seen):
                    raise UnreadableError(f"a name from before: {digit}")
                parts.append(seen[int(digit)])
                continue
            if self.has(r"\?\$"):
                parts.append(self._template(self.take(r"\w+@")[:-1]))
            else:
                parts.append(self.take(r"\w+@")[:-1])
            seen.append(parts[-1])
        return "::".join(reversed(parts))

    def _template(self, name: str) -> str:
        given, seen = [], [name]
        while not self.has("@"):
            given.append(self._number() if self.has(r"\$0") else self._spelled(seen))
        told = ",".join(given)
        return f"{name}<{told}{' ' if told.endswith('>') else ''}>"

    def _number(self) -> str:
        sign = "-" if self.has(r"\?") else ""
        return f"{sign}{self.count()}"

    def _spelled(self, seen: list[str]) -> str:
        if self.has("[TUV]"):
            return self._class(seen)
        if self.has("W4"):
            return f"enum {self._class(seen)}"
        if kind := self.has("P[AB]"):
            return f"{self._spelled(seen)}{' const' if kind[-1] == 'B' else ''} *"
        return _SPELLED[self.take(r"[C-KMNOX]|_[JKN]")]


@lru_cache(maxsize=65536)
def row_of(name: str) -> tuple[list[int], int | Held] | None:
    """(how many elements each row in an array has, the bytes of one of these or the class that it is made of) as the name
    of a variable says, or None if it does not."""
    try:
        return _ElementReader(name).row()
    except (UnreadableError, RecursionError):
        return None


def function_of(name: str) -> str | None:
    """The plain name of the function that a variable is one of. The records name that ahead of a class of its own, but
    the name of the variable does not."""
    found = _WITHIN.match(name)
    return found and found[1]
