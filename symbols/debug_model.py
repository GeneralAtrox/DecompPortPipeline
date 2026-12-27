"""Records that every debug reader returns. No dependency on the symbol graph.

`va` is whatever the format records: a virtual address for maps, ELF and PEF, an image-relative
address (RVA) for PDBs. An extraction says which in its `warnings`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from formats.base import FormatError

STORAGES = ("stack", "reg", "param", "unknown")
TYPE_KINDS = ("struct", "class", "union", "enum", "typedef")
SYMBOL_KINDS = ("func", "data", "vtable", "rtti", "unknown")


class DebugFormatError(FormatError):
    """Debug information is truncated, damaged or of a kind the readers do not support."""


@dataclass(frozen=True, slots=True)
class DebugLocal:
    name: str
    type_name: str
    offset: int  # frame offset for stack and param, register number for reg
    size: int
    storage: str = "unknown"


@dataclass(frozen=True, slots=True)
class DebugField:
    name: str
    type_name: str
    offset: int
    size: int


@dataclass(frozen=True, slots=True)
class DebugType:
    name: str
    kind: str
    size: int
    fields: tuple[DebugField, ...] = ()
    enums: tuple[tuple[str, int], ...] = ()
    base_types: tuple[DebugField, ...] = ()  # name is the base class, offset its displacement


@dataclass(frozen=True, slots=True)
class DebugSymbol:
    name: str  # empty when the evidence proves a function but does not name it
    va: int
    size: int = 0
    kind: str = "unknown"
    section: str = ""
    unit: str = ""
    locals_info: tuple[DebugLocal, ...] = ()
    source_file: str = ""
    line: int = 0


@dataclass(frozen=True, slots=True)
class DebugExtraction:
    format_name: str
    source_path: str
    symbols: tuple[DebugSymbol, ...] = ()
    types: tuple[DebugType, ...] = ()
    units: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass
class Collector:
    """What a reader has found so far. Repeats of a symbol or unit are kept once."""

    symbols: dict[tuple[int, str, str], DebugSymbol] = field(default_factory=dict)
    types: dict[tuple[str, str], DebugType] = field(default_factory=dict)
    units: dict[str, None] = field(default_factory=dict)
    warnings: dict[str, None] = field(default_factory=dict)

    def symbol(self, symbol: DebugSymbol) -> None:
        self.symbols.setdefault((symbol.va, symbol.section, symbol.name), symbol)

    def type(self, record: DebugType) -> None:
        """A definition with members wins over an empty one of the same name."""
        key = (record.kind, record.name)
        old = self.types.get(key)
        if old is None or not (old.fields or old.enums or old.size):
            self.types[key] = record

    def unit(self, name: str) -> None:
        if name:
            self.units.setdefault(name)

    def warn(self, message: str) -> None:
        self.warnings.setdefault(message)

    def result(self, format_name: str, source_path: str = "") -> DebugExtraction:
        return DebugExtraction(
            format_name,
            source_path,
            tuple(sorted(self.symbols.values(), key=lambda s: (s.section, s.va, s.name))),
            tuple(self.types.values()),
            tuple(self.units),
            tuple(self.warnings),
        )


def size_by_next(symbols: Iterable[DebugSymbol], ends: dict[str, int]) -> list[DebugSymbol]:
    """Give each unsized symbol the distance to the next address in its section.

    `ends` holds the address just past each section, where it is known.
    """
    symbols = list(symbols)
    starts: dict[str, list[int]] = {}
    for symbol in symbols:
        starts.setdefault(symbol.section, []).append(symbol.va)
    following: dict[tuple[str, int], int] = {}
    for section, addresses in starts.items():
        ordered = sorted(set(addresses))
        for low, high in zip(ordered, ordered[1:] + [ends.get(section, ordered[-1])]):
            following[section, low] = max(high - low, 0)
    return [
        # Neither linker padding nor an unrelated next symbol can size an MSVC vtable.
        s if s.size or s.name.startswith("??_7") else DebugSymbol(
            s.name, s.va, following[s.section, s.va], s.kind, s.section, s.unit,
            s.locals_info, s.source_file, s.line,
        )  # fmt: skip
        for s in symbols
    ]
