"""What the cold synthesizer gives back, and a class while evidence for it is gathered."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from symbols.cold.layout import ColdField
from symbols.cold.sigs import ColdSignature
from symbols.readers.rtti import VTable


@dataclass(frozen=True)
class ColdClass:
    """`tables` has a vtable for each base with virtual functions, the one at offset 0 first.
    `size_source` is "alloc" where a `new` told the size, else "access": it is at least that."""

    name: str
    tables: tuple[VTable, ...] = ()
    bases: tuple[tuple[str, int], ...] = ()  # direct ones, with their offsets
    fields: tuple[ColdField, ...] = ()
    size: int = 0
    size_source: str = "access"
    methods: tuple[int, ...] = ()  # that get the object itself in `ecx`
    vptrs: tuple[int, ...] = ()
    has_rtti: bool = False

    @property
    def slots(self) -> tuple[int, ...]:
        return next((table.slots for table in self.tables if table.offset == 0), ())


@dataclass(frozen=True)
class ColdProgram:
    classes: tuple[ColdClass, ...]
    signatures: Mapping[int, ColdSignature]
    seconds: float = 0.0
    allocations: int = 0  # places that allocate an object of a known class


@dataclass
class Draft:
    """A class while evidence for it is gathered."""

    name: str
    tables: list[VTable] = field(default_factory=list)
    bases: dict[tuple[str, int], None] = field(default_factory=dict)
    has_rtti: bool = False
    seeds: set[tuple[int, int]] = field(default_factory=set)  # (function, offset it gets)
    evidence: Counter = field(default_factory=Counter)
    pointers: set[int] = field(default_factory=set)
    addressed: set[int] = field(default_factory=set)  # pointers that code reads or writes through
    indexed: set[int] = field(default_factory=set)
    vptrs: set[int] = field(default_factory=set)
    methods: set[int] = field(default_factory=set)
    sizes: Counter = field(default_factory=Counter)
    gathered: set[tuple[int, int]] = field(default_factory=set)
    holds: set[tuple[int, str]] = field(default_factory=set)  # field: class of what it points to
    receivers: set[tuple[int, int]] = field(default_factory=set)  # field: function it is passed to

    def absorb(self, other: Draft, shift: int, low: int = 0, high: int = 1 << 30) -> None:
        """Take over what is known of the bytes `low` to `high` of another class, moved."""
        def moved(places: Iterable[int]) -> set[int]:
            return {at + shift for at in places if low <= at < high}

        for (at, kind), count in list(other.evidence.items()):
            if low <= at < high:
                self.evidence[at + shift, kind] = max(self.evidence[at + shift, kind], count)
        self.pointers |= moved(other.pointers)
        self.addressed |= moved(other.addressed)
        self.indexed |= moved(other.indexed)
        self.vptrs |= moved(other.vptrs)


def classes_by(classes: Iterable[ColdClass]) -> dict[str, ColdClass]:
    return {one.name: one for one in classes}
