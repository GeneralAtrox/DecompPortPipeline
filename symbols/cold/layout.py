"""From the reads and writes of an object to its fields."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Collection, Mapping
from dataclasses import dataclass

WIDTHS = {"f8": 8, "i8": 8, "f4": 4, "i4": 4, "p4": 4, "w4": 4, "i2": 2, "i1": 1, "t1": 1, "lea": 0}
_TYPES = {
    "f8": "double", "i8": "__int64", "f4": "float", "w4": "float", "p4": "void*", "i4": "uint32_t",
    "i2": "uint16_t", "i1": "uint8_t", "t1": "uint8_t", "lea": "object",
}  # fmt: skip
SIZES = {_TYPES[kind]: width for kind, width in WIDTHS.items()}


@dataclass(frozen=True, slots=True)
class ColdField:
    """`object` is the type of a place that only its address is taken of: an array or a member
    with fields of its own, whose size is not known (0)."""

    offset: int
    size: int
    type_name: str
    seen: int = 1  # how many instructions speak for it
    indexed: bool = False  # it is the first element of an array

    @property
    def end(self) -> int:
        return self.offset + self.size


def _kind_at(
    offset: int, kinds: Mapping[str, int], is_pointer: bool, is_addressed: bool
) -> str | None:
    """The type that the accesses at one offset agree on best. A `float` is often moved as an
    integer, and a flag word tested one byte at a time, never the other way round. But nothing is
    ever read through a `float`: x87 code seems to use a pointer on paths that are never taken."""
    if kinds.get("f8"):
        return "f8"
    if kinds.get("f4") and not is_addressed:
        return "f4"
    whole = kinds.get("i4", 0) + kinds.get("p4", 0) + kinds.get("w4", 0)
    half, byte = kinds.get("i2", 0), kinds.get("i1", 0)
    if offset % 4 == 0 and whole and whole >= max(half, byte):
        if kinds.get("w4") and not is_pointer and not kinds.get("p4"):
            return "w4"
        return "p4" if is_pointer or kinds.get("p4") else "i4"
    if kinds.get("i8"):
        return "i8"
    if half and offset % 2 == 0 and half >= byte:
        return "i2"
    if byte or kinds.get("t1"):
        return "i1" if byte else "t1"
    if whole:
        return "i4"
    return "lea" if kinds.get("lea") else None


def resolve_fields(
    evidence: Mapping[tuple[int, str], int], pointers: Collection[int] = (),
    indexed: Collection[int] = (), vptrs: Collection[int] = (), limit: int | None = None,
    addressed: Collection[int] = (),
) -> tuple[ColdField, ...]:  # fmt: skip
    """Fields that do not overlap, by offset. `limit` is the object's size where it is known. Of the
    `pointers`, something is read or written through those in `addressed`."""
    places: dict[int, Counter] = defaultdict(Counter)
    for (offset, kind), count in evidence.items():
        places[offset][kind] += count
    found: list[tuple[ColdField, str]] = []
    for offset in sorted(places):
        kind = _kind_at(offset, places[offset], offset in pointers, offset in addressed)
        if kind is None or offset < 0 or any(
            at - max(WIDTHS[kind], 1) < offset < at + 4 for at in vptrs
        ):
            continue
        seen = sum(n for name, n in places[offset].items() if name != "lea") or places[offset]["lea"]
        field = ColdField(offset, WIDTHS[kind], _TYPES[kind], seen, offset in indexed)
        if limit is not None and max(field.end, offset + 1) > limit:
            continue
        _settle(found, field, kind)
    return tuple(field for field, _ in found)


def _settle(found: list[tuple[ColdField, str]], field: ColdField, kind: str) -> None:
    """Add a field behind the others, or decide which one of two that overlap is real."""
    while found and found[-1][0].end > field.offset:
        before, its_kind = found[-1]
        if kind in ("lea", "t1") or its_kind == "f8" and WIDTHS[kind] == 4 and (
            field.offset == before.offset + 4 and kind != "f4"
        ):
            return  # the address of a part, a byte of flags, the upper half of a `double`
        misplaced = before.offset % max(before.size, 1) != 0 and its_kind != "f8"
        if not misplaced and before.seen >= field.seen:
            return
        found.pop()  # a copy of several small fields at once, say
        narrow = next((k for k in ("i2", "i1") if before.offset + WIDTHS[k] <= field.offset
                       and before.offset % WIDTHS[k] == 0), None)  # fmt: skip
        if narrow and not misplaced and its_kind in ("i4", "i2"):
            found.append(
                (ColdField(before.offset, WIDTHS[narrow], _TYPES[narrow], before.seen), narrow)
            )
            break
    found.append((field, kind))


def extent(fields: Collection[ColdField], vptrs: Collection[int] = ()) -> int:
    """The least size, a multiple of 4, that holds all of them."""
    ends = [max(field.end, field.offset + 1) for field in fields] + [at + 4 for at in vptrs]
    return max(ends, default=0) + 3 & ~3
