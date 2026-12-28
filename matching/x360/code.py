"""What compiled Xbox 360 code is made of, wherever it comes from: a function with its relocated
fields, where each of them leads, and the data behind them."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from formats.coff_debug import declared_variables
from formats.coff_ppc import ADDR32
from formats.object_unit import ObjectUnit
from formats.xenon_pdata import PdataEntry

POOL = "__pool@"  # where the linker's code generator puts constants together
_LITERAL = re.compile(rf"__(?:real|xmm|vmx)@|\?\?_C@|{POOL}")
_ANONYMOUS = re.compile(r"\$|__[a-z]\w*\$")  # `$SG123`, `__ehfuncinfo$?f@@YAXXZ`

_TEXT_LITERAL = re.compile(r"\$SG\d+")  # a string, which can be writable
_TABLE = re.compile(r"\$|__[a-z]\w*\$")  # of the compiler's, such as `__ehfuncinfo$?f@@YAXXZ`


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


def trimmed(code: bytes, fields: Iterable[Field], unwind: Iterable[PdataEntry]) -> int:
    """Only zeros beyond every declared body, funclet and relocation can be alignment."""
    end, last = len(code), max((field.offset + 4 for field in fields), default=0)
    last = max(last, max((row.end_va for row in unwind), default=0))
    while end - 4 >= last and not any(code[end - 4 : end]):
        end -= 4
    return end


def private_variables(unit: ObjectUnit) -> frozenset[str]:
    """The variables that only this file can name: nothing but the project knows where the original
    has them. Strings and tables that the compiler made are none: their contents are all they are."""
    sections = {section.index: section for section in unit.sections}
    declared = {symbol for symbol, _, _ in declared_variables(unit)}
    found = set()
    for symbol in unit.symbols:
        section = sections.get(symbol.section_index)
        if section is None or section.executable or symbol.storage_class == "section":
            continue
        name = symbol.name
        if symbol.storage_class == "external":
            is_private = "?A0x" in name and not name.startswith("??_")
        else:
            is_made = _TEXT_LITERAL.match(name) or section.readonly and _TABLE.match(name)
            is_private = name in declared or not is_made
        if is_private:
            found.add(name)
    return frozenset(found)


def outside_addresses(unit: ObjectUnit) -> dict[tuple[str, int], tuple[str, int]]:
    """{(variable, place in it): (another one, distance)} of the addresses in data that are made from
    a variable of the unit and are not in it."""
    variables = [s for s in unit.symbols if s.section_index is not None and s.storage_class != "section" and s.size]
    by_name, found = {symbol.name: symbol for symbol in variables}, {}
    for holder in variables:
        for site in unit.relocs_by_section.get(holder.section_index, ()):
            other, at = by_name.get(site.target_name), site.offset - holder.offset
            if site.kind == ADDR32 and other and 0 <= at < holder.size and not 0 <= site.addend < other.size:
                found[holder.name, at] = other.name, site.addend
    return found
