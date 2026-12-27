"""PlayStation 2 programs that Metrowerks linked: the main part and the overlays that share addresses.

The linker gives every overlay a program header without bytes in the main file, in the order of the
overlays' numbers, and writes the overlays to files that begin with `MWo3`. That header is loaded
with the rest. A game may pack several of them into one file behind a table of offsets and sizes.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

from core.cleanroom import assert_clean_room_path
from formats.base import BinaryImage, FormatError, c_string, take
from formats.elf import MAGIC as ELF_MAGIC, parse_elf_image, stored_bytes, _ElfReader

MAIN = "main"
OVERLAY_MAGIC = b"MWo3"
OVERLAY_HEADER = 0x40
MACH_5900 = 0x00920000  # in the ELF header's flags
_CATS_LONG = 1  # a flag of a `.mwcats` entry that has another word


class OverlayError(FormatError):
    """An address belongs to more than one overlay, or to none, and nobody said which is meant."""


@dataclass(frozen=True, eq=False)
class Ps2Part:
    """What is loaded together. `text` is known where the file states it: in every overlay, and not
    in a main program without section headers. `init` is the table of static initialisers."""

    name: str
    va: int
    data: bytes = field(repr=False)
    size: int  # in memory, with what is zero at first
    number: int = 0  # of the overlay; the main program has none
    text: tuple[int, int] | None = None
    init: tuple[int, int] = (0, 0)
    source: str = ""

    @property
    def end(self) -> int:
        return self.va + self.size

    @property
    def stored_end(self) -> int:
        return self.va + len(self.data)

    def __contains__(self, va: int) -> bool:
        return self.va <= va < self.end

    def read(self, va: int, size: int) -> bytes:
        if not self.va <= va <= va + size <= self.end:
            raise FormatError(f"{va:#x}+{size:#x} is outside {self.name}")
        return self.data[va - self.va : va - self.va + size].ljust(size, b"\0")

    def words(self, start: int, end: int) -> list[int]:
        return list(struct.unpack(f"<{(end - start) // 4}I", self.read(start, end - start & ~3)))


@dataclass(frozen=True, eq=False)
class Ps2Program:
    """`slots` are the ranges that the main file keeps for overlays: (address, size) by number."""

    main: Ps2Part
    overlays: tuple[Ps2Part, ...] = ()
    entry: int = 0
    gp: int | None = None
    slots: tuple[tuple[int, int], ...] = ()

    @property
    def parts(self) -> tuple[Ps2Part, ...]:
        return self.main, *self.overlays

    def part(self, name: str) -> Ps2Part:
        """By name, or by the number of an overlay: a linker may give two of them one name."""
        for part in self.parts:
            if part.name == name or part.number and name == str(part.number):
                return part
        raise OverlayError(f"there is no part {name!r}; there are {', '.join(p.name for p in self.parts)}")

    def holding(self, va: int) -> list[Ps2Part]:
        return [part for part in self.parts if va in part]

    def at(self, va: int, name: str = "") -> Ps2Part:
        """The part that has an address. Where several overlays do, `name` has to say which."""
        if name:
            part = self.part(name)
            if va not in part:
                raise OverlayError(f"{va:#x} is not in {name}")
            return part
        found = self.holding(va)
        if len(found) == 1:
            return found[0]
        if any(start <= va < start + size for start, size in self.slots) or found:
            raise OverlayError(f"{va:#x} is in an overlay: say which of {', '.join(p.name for p in found) or 'them'}")
        raise OverlayError(f"{va:#x} is in no part of the program")


def parse_overlay(data: bytes, source: str = "") -> Ps2Part:
    """One `MWo3` file."""
    if data[:4] != OVERLAY_MAGIC:
        raise FormatError("not an overlay of the Metrowerks linker")
    number, va, text, initialised, zero, init, init_end = struct.unpack_from("<7I", data, 4)
    stored = OVERLAY_HEADER + text + initialised
    name = c_string(data[:OVERLAY_HEADER] + b"\0", 32, "overlay name")
    start = va + OVERLAY_HEADER
    if not number or va % 4 or text % 4 or not name or not va <= init <= init_end <= va + stored + zero:
        raise FormatError(f"overlay {name!r} has a damaged header")
    return Ps2Part(name, va, take(data, 0, stored, "overlay"), stored + zero, number,
                   (start, start + text), (init, init_end), source)  # fmt: skip


def overlays_in(data: bytes, source: str = "") -> list[Ps2Part]:
    """An overlay file, or a container: four bytes, a count, then an offset and a size for each."""
    if data[:4] == OVERLAY_MAGIC:
        return [parse_overlay(data, source)]
    count = struct.unpack_from("<I", data, 4)[0] if len(data) >= 8 else 0
    if not 0 < count <= 256 or 8 + 8 * count > len(data):
        raise FormatError("neither an overlay nor a table of overlays")
    found, end = [], 8 + 8 * count
    for offset, size in struct.iter_unpack("<2I", data[8:end]):
        if offset < end or offset + size > len(data):
            raise FormatError(f"entry {len(found)} of the table of overlays is outside the file or overlaps another")
        found.append(parse_overlay(data[offset : offset + size], source))
        end = offset + size
    return found


def parse_program(data: bytes, overlays: Iterable[Ps2Part] = (), source: str = "") -> Ps2Program:
    """The main file with its overlays, each checked against the program header kept for it."""
    if not data.startswith(ELF_MAGIC):
        raise FormatError("a PlayStation 2 program is an ELF file")
    reader = _ElfReader(data, stored_bytes)
    if reader.arch != "mips_32_le" or reader.header.e_flags & 0x00FF0000 != MACH_5900:
        raise FormatError("an ELF file for another processor than the R5900")
    loaded, slots = [], []
    for segment in reader.elf.iter_segments("PT_LOAD"):
        at, size, stored = segment["p_vaddr"], segment["p_memsz"], segment["p_filesz"]
        if stored:
            loaded.append((at, size, take(data, segment["p_offset"], stored, "ELF segment")))
        elif size:
            slots.append((at, size))
    if len(loaded) != 1:
        raise FormatError(f"{len(loaded)} loaded parts; one is supported")
    (va, size, content), = loaded
    main = Ps2Part(MAIN, va, content, size, source=source)
    given = tuple(sorted(overlays, key=lambda part: part.number))
    for part in given:
        if not part.number <= len(slots):
            raise FormatError(f"{part.name} is overlay {part.number}, and the program has {len(slots)}")
        if slots[part.number - 1] != (part.va, part.size):
            raise FormatError(f"{part.name} does not fit the program header of overlay {part.number}")
    if len({part.number for part in given}) != len(given) or len({p.name for p in given}) != len(given):
        raise FormatError("two overlays have one number or one name")
    gp = next((struct.unpack("<I", reader.content(i)[20:24])[0] for i, header in enumerate(reader.headers)
               if header.type == 0x70000006 and header.size >= 24), None)  # .reginfo  # fmt: skip
    return Ps2Program(main, given, reader.header.e_entry, gp, tuple(slots))


def load_program(path: str | os.PathLike[str], overlays: Iterable[str | os.PathLike[str]] = ()) -> Ps2Program:
    source = assert_clean_room_path(path)
    parts = [part for other in overlays for part in _overlay_file(assert_clean_room_path(other))]
    try:
        return parse_program(source.read_bytes(), parts, source.name)
    except (struct.error, ValueError) as error:
        raise FormatError(f"{source.name}: {error}") from error


def _overlay_file(path: Path) -> list[Ps2Part]:
    try:
        return overlays_in(path.read_bytes(), path.name)
    except (struct.error, ValueError) as error:
        raise FormatError(f"{path.name}: {error}") from error


def symbol_image(path: str | os.PathLike[str]) -> BinaryImage:
    """The main file with the names, sizes and relocations that a build with symbols has."""
    source = assert_clean_room_path(path)
    return parse_elf_image(source.read_bytes(), source.name)


def catalogue_entries(data: bytes) -> Iterator[tuple[int, int]]:
    """(address, size) of each function in a `.mwcats` section, which only the linker's output has."""
    at = 0
    while at + 8 <= len(data):
        kind, flags, size, va = struct.unpack_from("<BBHI", data, at)
        if kind != 2 or flags & ~_CATS_LONG:
            raise FormatError(f".mwcats entry at {at:#x} is of an unknown kind {kind:#x}, {flags:#x}")
        yield va, size
        at += 12 if flags & _CATS_LONG else 8
