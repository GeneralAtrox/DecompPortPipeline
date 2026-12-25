"""The variables without initial values of a SuperH file, against the room that the game has for them.

No byte of the game shows their sizes, so a truncated array would pass unless something else says
how long it is. SHC puts all of them into `.bss`. GNU C keeps only the static ones there and makes
the others common symbols, which are in no section: the linker places them, and the game's symbols
say where. If several files have the same one, or one file defines it, there is only one of it.

The next variable's address is no proof of a size: a few bytes in front of it may be there for its
alignment, or be a variable of another file, since the linker puts the common symbols of all files
between each other. So `bss_size` counts only the bytes that the file itself has, never what lies
between two of its variables. That sum settles one size at most, and only if the variable does not
reach up to the next, where a `bss_size` that was measured from end to end would hide a wrong one.
Nor does it settle any if the file may lack a variable, whose bytes another could have taken over.
"""
from __future__ import annotations

from typing import Mapping, NamedTuple

from formats import SymbolDef
from matching.sh_link import LinkedObject, LinkedSection

_USUAL_ALIGNMENT = 4  # the largest of a variable, unless the file asks for more
_Places = Mapping[str, int]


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


def commons(linked: LinkedObject) -> list[SymbolDef]:
    return [symbol for symbol in linked.unit.symbols if symbol.storage_class == "common"]


def storage_errors(
    linked: LinkedObject, bss_size: int | None, symbols: _Places, sizes: _Places
) -> list[tuple[int | None, str]]:
    """What is wrong, each with its address if it has one. `bss_size` is how many bytes `.bss` and
    all common symbols of the file have together, without what lies between them. `sizes` has the
    sizes of some of the game's symbols. Without `bss_size` each common symbol and `.bss` need their
    own size there, and with it all but one, or that one too if another variable begins where it
    ends or if the file lacks a variable of the game that is right beside its own."""
    found: list[tuple[int | None, str]] = []
    shared = sum(sizes.get(symbol.name, 0) for symbol in commons(linked))
    room = None if bss_size is None else bss_size - shared
    places = [
        _Block(p.section.name, p.va, p.section.size, 0, _is_sized(linked, p, room, symbols, sizes))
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
    if total != bss_size:
        names = ", ".join(f"{b.name} {b.size:#x}" for b in blocks) or "nothing"
        text = f".bss and common symbols have {total:#x} bytes, not {bss_size:#x}: {names}"
        return [*found, (blocks[0].va if blocks else None, text)]
    free = [block for block in blocks if not block.is_sized]
    lacking = _lacking(linked, blocks, symbols, sizes) if free else []
    hides = any(a in free and a.end == b.va and b.possible_alignment > 1 for a, b in pairs)
    # One that is too short could make up for one that is too long, or that is not there.
    if len(free) > 1 or free and (hides or lacking):
        text = "is not certain from `bss_size` alone; give `size` with its address in `symbols`"
        text += f", as the file may lack {', '.join(lacking)}" if lacking else ""
        named = [block for block in free if block.name not in empty] or free
        found += [(b.va, f"the size {b.size:#x} of {b.name} {text}") for b in named]
    return found


def _is_sized(
    linked: LinkedObject, place: LinkedSection, room: int | None, symbols: _Places, sizes: _Places
) -> bool:
    """Whether the game's symbols have the size of a section, or in ELF of each variable in it. The
    latter says nothing of variables that the file lacks, so the symbols may have no other within
    `room`, which is the most that the section can have."""
    section = place.section
    if section.name in sizes:
        return True
    own = sorted(
        (s.offset, s.size, s.name) for s in linked.unit.symbols
        if s.section == section.name and s.size and s.storage_class != "section"
    )  # fmt: skip
    if linked.unit.format_name != "elf" or room is None or not own:
        return False
    end = 0
    for first, size, name in [*own, (section.size, 0, "")]:
        if first - end >= _USUAL_ALIGNMENT or name and name not in sizes:
            return False
        end = max(end, first + size)
    others = set(symbols.values()) - {symbols.get(symbol.name) for symbol in commons(linked)}
    return not any(place.end <= va < place.va + room for va in others)


def _lacking(
    linked: LinkedObject, blocks: list[_Block], symbols: _Places, sizes: _Places
) -> list[str]:
    """Variables of the game right beside those of the file, or inside them, that the file does not
    have. SHC has no common symbols and does not name what is in `.bss`, so nothing can be lacking
    there that `bss_size` does not show."""
    if linked.unit.format_name == "sysrof":
        return []
    own = {*linked.defined().values(), *(block.va for block in blocks)}
    return sorted(
        name for name, size in sizes.items()
        if size and name in symbols and symbols[name] not in own and any(
            block.va - size - _USUAL_ALIGNMENT < symbols[name] < block.end + _USUAL_ALIGNMENT
            for block in blocks
        )
    )  # fmt: skip


def _overlaps(places: list[_Block], sections: set[str]) -> list[tuple[int | None, str]]:
    """Common symbols that share an address with something else of the file."""
    found, last = [], None
    for place in sorted(places, key=lambda place: (place.va, place.end)):
        if last and last.end > place.va and not {last.name, place.name} <= sections:
            found.append((place.va, f"{place.name} begins inside {last.name}"))
        if last is None or place.end > last.end:
            last = place
    return found
