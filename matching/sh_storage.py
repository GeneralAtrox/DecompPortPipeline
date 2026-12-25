"""The variables without initial values of a SuperH file, against the room that the game has for them.

No byte of the game shows their sizes, so a truncated array would pass unless something else says
how long it is. SHC puts all of them into `.bss`. GNU C keeps only the static ones there and makes
the others common symbols, which are in no section: the linker places them, and the game's symbols
say where. If several files have the same one, or one file defines it, there is only one of it.
"""
from __future__ import annotations

from typing import Mapping, NamedTuple

from formats import SymbolDef
from matching.sh_link import LinkedObject

_LARGEST_ALIGNMENT = 4  # of anything in `.bss`, which does not say what it needs


class _Block(NamedTuple):
    name: str
    va: int
    size: int
    alignment: int
    is_sized: bool = False  # the game's symbols say how long it is

    @property
    def end(self) -> int:
        return self.va + self.size

    def is_next_to(self, after: _Block) -> bool:
        """Whether nothing but alignment is between them."""
        return 0 <= after.va - self.end < after.alignment


def commons(linked: LinkedObject) -> list[SymbolDef]:
    return [symbol for symbol in linked.unit.symbols if symbol.storage_class == "common"]


def storage_errors(
    linked: LinkedObject, bss_size: int | None, symbols: Mapping[str, int], sizes: Mapping[str, int]
) -> list[tuple[int | None, str]]:
    """What is wrong, each with its address if it has one. `bss_size` is the room for `.bss` and all
    common symbols of the file, with what alignment puts between them. `sizes` has the sizes of some
    of the game's symbols. Each common symbol needs its own size there, or `bss_size` must leave no
    doubt about it."""
    found: list[tuple[int | None, str]] = []
    places = [
        _Block(p.section.name, p.va, p.section.size, _LARGEST_ALIGNMENT)
        for p in linked.sections.values() if p.section.size
    ]  # fmt: skip
    empty = {section.name for section in linked.unit.sections if section.bss}
    blocks = [place for place in places if place.name in empty]
    total = sum(section.size for section in linked.unit.sections if section.bss)
    for symbol in commons(linked):
        name, size, alignment = symbol.name, symbol.size, max(symbol.offset, 1)
        total += size
        if (wanted := sizes.get(name)) not in (None, size):
            found.append((symbols.get(name), f"{name} has {size:#x} bytes, not {wanted:#x}"))
        if (va := symbols.get(name)) is None:
            found.append((None, f"the game's symbols do not have the variable {name}"))
            continue
        if va % alignment:
            found.append((va, f"{name} needs an address that is a multiple of {alignment}"))
        blocks.append(_Block(name, va, size, alignment, wanted is not None))
        places.append(blocks[-1])
    found += _overlaps(places, {section.name for section in linked.unit.sections})
    blocks.sort(key=lambda block: block.va)
    pairs = list(zip(blocks, blocks[1:]))
    if bss_size is None:
        text = "bytes without initial values, but neither `bss_size` nor its own size is given"
        return found + [(b.va, f"{b.name} has {b.size:#x} {text}") for b in blocks if not b.is_sized]
    total += sum(after.va - block.end for block, after in pairs if block.is_next_to(after))
    if total != bss_size:
        names = ", ".join(f"{b.name} {b.size:#x}" for b in blocks) or "nothing"
        text = f".bss and common symbols have {total:#x} bytes, not {bss_size:#x}: {names}"
        return [*found, (blocks[0].va if blocks else None, text)]
    # One that is too short could make up for one that is too long, unless each ends at the next.
    free = [b for b, after in pairs if not b.is_sized and not b.is_next_to(after)]
    free += [block for block in blocks[-1:] if not block.is_sized]
    if len(free) > 1:
        text = "is not certain from `bss_size` alone; give `size` with its address in `symbols`"
        found += [(b.va, f"the size {b.size:#x} of {b.name} {text}") for b in free if b.name not in empty]
    return found


def _overlaps(places: list[_Block], sections: set[str]) -> list[tuple[int | None, str]]:
    """Common symbols that share an address with something else of the file."""
    found, last = [], None
    for place in sorted(places, key=lambda place: (place.va, place.end)):
        if last and last.end > place.va and not {last.name, place.name} <= sections:
            found.append((place.va, f"{place.name} begins inside {last.name}"))
        if last is None or place.end > last.end:
            last = place
    return found
