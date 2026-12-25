"""What the three SuperH object formats share: an object that also says which bytes are data, and
names as C spells them."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Literal, Mapping, NamedTuple

from arch.sh import KINDS
from formats.object_unit import ObjectUnit

MarkKind = Literal["code", "data", "switch8", "switch16", "switch32"]
SWITCH_WIDTHS = {"switch8": 1, "switch16": 2, "switch32": 4}


_IN_INSTRUCTIONS = ("branch12", "branch8", "pool")


def holds_data(kind: str) -> bool:
    """Whether a relocation changes a constant, so that no instruction can be there."""
    return KINDS[kind][0] not in _IN_INSTRUCTIONS


class Mark(NamedTuple):
    """`code` and `data` say what the bytes from `offset` on are, up to the next such mark. The
    others say that one entry of a PC-relative switch table is there."""

    offset: int
    kind: MarkKind


@dataclass(frozen=True, eq=False)
class ShObjectUnit(ObjectUnit):
    """`marks` and `holes` map a section's index to what the file says beyond its bytes. A hole is
    a range that the file reserves without giving a value: the linker fills it."""

    marks: Mapping[int, tuple[Mark, ...]] = field(default_factory=dict)
    holes: Mapping[int, tuple[tuple[int, int], ...]] = field(default_factory=dict)


def signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def c_names(names: Iterable[str]) -> dict[str, str]:
    """How C spells each name: without the one underscore that the compiler puts before it. A name
    keeps the underscore where another symbol of the object already has the name without it."""
    names = list(names)
    taken = set(names)
    return {
        name: name[1:] if len(name) > 1 and name[0] == "_" and name[1:] not in taken else name
        for name in names
    }
