"""The variables without initial values of a SuperH file, against the room that the game has for them.

No byte of the game shows their sizes, so a truncated array would pass unless something else says
how long it is. SHC puts all of them into `.bss`. GNU C keeps only the static ones there and makes
the others common symbols, which are in no section: the linker places them, and the game's symbols
say where. If several files have the same one, or one file defines it, there is only one of it.

The next variable's address is no proof of a size: up to three bytes in front of it may be there for
its alignment, and `short first[3]` would pass as `short first[4]` or `char first[1]`. What the file
says about that alignment proves nothing either, since its type may be as wrong as the size. So the
size of the whole room settles one variable at most, and only one that does not reach up to the next.
"""
from __future__ import annotations

from typing import Mapping, NamedTuple

from formats import SectionView, SymbolDef
from matching.sh_link import LinkedObject

_USUAL_ALIGNMENT = 4  # the largest of a variable, unless the file asks for more


class _Block(NamedTuple):
    name: str
    va: int
    size: int
    alignment: int  # 0 where the file does not say it, as for `.bss` and in COFF
    is_sized: bool = False  # the game's symbols say how long it is

    @property
    def end(self) -> int:
        return self.va + self.size

    @property
    def possible_alignment(self) -> int:
        """The largest that the variable of the game can have, which is at the same address."""
        largest = max(_USUAL_ALIGNMENT, self.alignment)
        return min(self.va & -self.va or largest, largest)

    def gap(self, after: _Block, alignment: int) -> int:
        """The bytes between them if `after` is at the next multiple of `alignment`, or else 0:
        then they belong to another file."""
        between = after.va - self.end
        return between if 0 < between < alignment else 0


def commons(linked: LinkedObject) -> list[SymbolDef]:
    return [symbol for symbol in linked.unit.symbols if symbol.storage_class == "common"]


def storage_errors(
    linked: LinkedObject, bss_size: int | None, symbols: Mapping[str, int], sizes: Mapping[str, int]
) -> list[tuple[int | None, str]]:
    """What is wrong, each with its address if it has one. `bss_size` is the room for `.bss` and all
    common symbols of the file, with what alignment puts between them. `sizes` has the sizes of some
    of the game's symbols. Without `bss_size` each common symbol needs its own size there, and with
    it all but one, or that one too if another variable begins where it ends."""
    found: list[tuple[int | None, str]] = []
    places = [
        _Block(p.section.name, p.va, p.section.size, 0, _is_sized(linked, p.section, sizes))
        for p in linked.sections.values() if p.section.size
    ]  # fmt: skip
    empty = {section.name for section in linked.unit.sections if section.bss}
    blocks = [place for place in places if place.name in empty]
    total = sum(section.size for section in linked.unit.sections if section.bss)
    for place in blocks:
        if (wanted := sizes.get(place.name, place.size)) != place.size:
            found.append((place.va, f"{place.name} has {place.size:#x} bytes, not {wanted:#x}"))
    for symbol in linked.unit.symbols if linked.unit.format_name == "elf" else ():
        if symbol.section in empty and symbol.size and sizes.get(symbol.name, symbol.size) != symbol.size:
            text = f"{symbol.name} has {symbol.size:#x} bytes, not {sizes[symbol.name]:#x}"
            found.append((symbols.get(symbol.name), text))
    for symbol in commons(linked):
        name, size, alignment = symbol.name, symbol.size, symbol.offset
        total += size
        if (wanted := sizes.get(name)) not in (None, size):
            found.append((symbols.get(name), f"{name} has {size:#x} bytes, not {wanted:#x}"))
        if (va := symbols.get(name)) is None:
            found.append((None, f"the game's symbols do not have the variable {name}"))
            continue
        if alignment and va % alignment:
            found.append((va, f"{name} needs an address that is a multiple of {alignment}"))
        blocks.append(_Block(name, va, size, alignment, wanted is not None))
        places.append(blocks[-1])
    found += _overlaps(places, {section.name for section in linked.unit.sections})
    blocks.sort(key=lambda block: block.va)
    pairs = list(zip(blocks, blocks[1:]))
    if bss_size is None:
        text = "bytes without initial values, but neither `bss_size` nor its own size is given"
        return found + [(b.va, f"{b.name} has {b.size:#x} {text}") for b in blocks if not b.is_sized]
    gaps = [block.gap(after, after.possible_alignment) for block, after in pairs]
    least = total + sum(block.gap(after, after.alignment) for block, after in pairs)
    most = least + sum(gap for gap, (_, after) in zip(gaps, pairs) if not after.alignment)
    if not least <= bss_size <= most:
        names = ", ".join(f"{b.name} {b.size:#x}" for b in blocks) or "nothing"
        text = f".bss and common symbols have {least:#x} bytes, not {bss_size:#x}: {names}"
        return [*found, (blocks[0].va if blocks else None, text)]
    free = [index for index, block in enumerate(blocks) if not block.is_sized]
    # One that is too short could make up for one that is too long, or for a gap in front of it.
    if len(free) > 1 or free and not _is_settled(free[0], blocks, gaps, bss_size - total):
        text = "is not certain from `bss_size` alone; give `size` with its address in `symbols`"
        named = [blocks[index] for index in free if blocks[index].name not in empty]
        named = named or [blocks[index] for index in free]
        found += [(b.va, f"the size {b.size:#x} of {b.name} {text}") for b in named]
    return found


def _is_settled(at: int, blocks: list[_Block], gaps: list[int], spare: int) -> bool:
    """Whether the block `at`, the only one of unknown size, has the one size that fits. `spare` is
    how much of the room the blocks leave for the gaps. If the block reaches up to the next, a
    shorter one with a gap behind it takes the same room."""
    if spare != sum(gaps[:at] + gaps[at + 1 :]):
        return False
    after = blocks[at + 1] if at + 1 < len(blocks) else None
    return after is None or after.va != blocks[at].end or after.possible_alignment == 1


def _is_sized(linked: LinkedObject, section: SectionView, sizes: Mapping[str, int]) -> bool:
    """Whether the game's symbols have the size of a section, or in ELF of each variable in it."""
    if section.name in sizes:
        return True
    names = [
        s.name for s in linked.unit.symbols
        if s.section == section.name and s.size and s.storage_class != "section"
    ]  # fmt: skip
    return linked.unit.format_name == "elf" and bool(names) and all(name in sizes for name in names)


def _overlaps(places: list[_Block], sections: set[str]) -> list[tuple[int | None, str]]:
    """Common symbols that share an address with something else of the file."""
    found, last = [], None
    for place in sorted(places, key=lambda place: (place.va, place.end)):
        if last and last.end > place.va and not {last.name, place.name} <= sections:
            found.append((place.va, f"{place.name} begins inside {last.name}"))
        if last is None or place.end > last.end:
            last = place
    return found
