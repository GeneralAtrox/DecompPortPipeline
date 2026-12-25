"""What compiled Xbox 360 code is made of, wherever it comes from: a function with its relocated
fields, where each of them leads, and the data behind them."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from formats.xenon_pdata import PdataEntry

POOL = "__pool@"  # where the linker's code generator puts constants together
_LITERAL = re.compile(rf"__(?:real|xmm|vmx)@|\?\?_C@|{POOL}")
_ANONYMOUS = re.compile(r"\$|__[a-z]\w*\$")  # `$SG123`, `__ehfuncinfo$?f@@YAXXZ`


def is_literal(name: str) -> bool:
    """A constant that is known by its contents."""
    return bool(_LITERAL.match(name))


def is_anonymous(name: str) -> bool:
    """A name that the compiler made for something that has none in the source."""
    return bool(_LITERAL.match(name) or _ANONYMOUS.match(name))


@dataclass(frozen=True, slots=True)
class Target:
    """Where a field leads. `self` is a place in the function itself, at `offset` from its first
    byte; `name` is something of which only the name is known; `data` has contents to compare;
    `function` is other code of the same unit."""

    kind: str
    name: str
    offset: int
    place: tuple[int, int] | None = None  # of the data that `name` stands for
    fallback: str = ""  # what the linker takes where nothing defines `name`
    is_private: bool = False  # a variable that the source names and no other file can

    @property
    def label(self) -> str:
        return f"{self.name}{self.offset:+#x}" if self.offset else self.name


@dataclass(frozen=True, slots=True)
class Field:
    offset: int
    kind: str
    target: Target


@dataclass(frozen=True)
class DataBlock:
    data: bytes
    fields: tuple[Field, ...]
    writable: bool
    bss: bool = False
    is_tls: bool = False


@dataclass(frozen=True)
class CompiledFunction:
    name: str
    code: bytes  # all of it: what lies before the entry, its exception funclets too
    entry: int
    fields: tuple[Field, ...]
    unwind: tuple[PdataEntry, ...]  # addresses from the first byte
    section: int
    start: int  # in the section

    @property
    def body_size(self) -> int:
        """The size of the function without what belongs to its exceptions."""
        own = [entry.function_bytes for entry in self.unwind if entry.begin_va == self.entry]
        return own[0] if own else len(self.code) - self.entry


def trimmed(code: bytes, fields: Iterable[Field]) -> int:
    """The length without the zeros that align whatever comes next."""
    end, last = len(code), max((field.offset + 4 for field in fields), default=0)
    while end - 4 >= last and not any(code[end - 4 : end]):
        end -= 4
    return end
