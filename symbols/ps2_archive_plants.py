"""Faults that naming from `.a` archives must not accept, with archives made of the made-up program.

The objects are written here, byte for byte: the code of a program's functions with empty fields,
and the relocations that say what belongs there.
"""
from __future__ import annotations

import struct
import tempfile
from pathlib import Path
from typing import Callable, Mapping, Sequence

from formats.archive import MAGIC
from formats.base import FormatError
from formats.ps2 import MACH_5900, parse_program
from symbols.ps2_archive import load_library, parse_archive
from symbols.ps2_fixture import (
    A0, A1, BASE, FUNCTIONS, NOP, V0, V1, Layout, Piece, beq, elf, high, leaf, lui, lw, main_pieces,
)  # fmt: skip
from symbols.ps2_functions import list_functions
from symbols.ps2_names import AMBIGUOUS, Library, name_functions

Results = tuple[dict[str, bool], dict[str, bool]]
Site = tuple[int, int, str]  # offset, relocation type, name
_JUMP, _HIGH, _LOW, _PC16, _FAR = 4, 5, 6, 10, "elsewhere"


def object_file(
    code: Sequence[int], functions: Mapping[str, tuple[int, int]], sites: Sequence[Site], flags: int = MACH_5900 | 0x20000001,
    kind: int = 2,
) -> bytes:  # fmt: skip
    """A relocatable object with one section of code. `functions` has (offset, size) by name; `kind`
    is what the symbols say they are: 2 for a function, 0 for nothing."""
    outside = sorted({name for _, _, name in sites} - set(functions))
    strings, symbols, numbers = b"\0", bytes(16), {}
    for name in [*functions, *outside]:
        at, size = functions.get(name, (0, 0))
        numbers[name] = len(symbols) // 16
        symbols += struct.pack("<3I2BH", len(strings), at, size, 0x10 | (kind if name in functions else 0), 0, name in functions)
        strings += name.encode() + b"\0"
    text = struct.pack(f"<{len(code)}I", *(word & 0xFFFFFFFF for word in code))
    relocations = b"".join(struct.pack("<2I", at, numbers[name] << 8 | what) for at, what, name in sites)
    titles = b"\0.text\0.rel.text\0.symtab\0.strtab\0"
    parts = [(1, 1, 6, text, 0, 0, 0), (7, 9, 0, relocations, 3, 1, 8), (17, 2, 0, symbols, 4, 1, 16), (25, 3, 0, strings + titles, 0, 0, 0)]
    offset, rows, body = 52, bytes(40), b""
    for title, what, access, data, link, info, step in parts:
        rows += struct.pack("<10I", len(strings) + title, what, access, 0, offset + len(body), len(data), link, info, 16 if step == 0 else 4, step)
        body += data.ljust(len(data) + 15 & ~15, b"\0")
    header = b"\x7fELF\x01\x01\x01" + bytes(9)
    header += struct.pack("<2H5I6H", 1, 8, 1, 0, 0, offset + len(body), flags, 52, 0, 0, 40, len(parts) + 1, 4)
    return header + body + rows


def archive(*members: bytes) -> bytes:
    found = MAGIC
    for number, data in enumerate(members):
        found += f"{f'made{number}.o/':<16}{0:<12}{0:<6}{0:<6}{644:<8}{len(data):<10}`\n".encode() + data + b"\n" * (len(data) & 1)
    return found


def _arms(at: Mapping[str, int], va: int) -> list[int]:
    """Two addresses, each with its `lui` in another arm of a branch than the straight reading says."""
    one, two = at["value"], at["pointers"]
    return [beq(A0, 0, 4), lui(V1, high(one)), lui(V1, high(two)), 4 << 26 | 2, lw(A1, two, V1), lw(A1, one, V1), *leaf(29, 24)]


def _layout() -> Layout:
    return Layout([Piece("pointed", _arms) if piece.name == "pointed" else piece for piece in main_pieces()], BASE)


class _Source:
    """The functions of a program as an object: their words with empty fields, and the sites."""

    def __init__(self, layout: Layout) -> None:
        at_place = {va: name for name, va in layout.places.items()}
        self.code = list(layout.words[: (layout.places["table"] - layout.base) // 4])
        self.functions = {name: (layout.places[name] - layout.base, layout.sizes[name]) for name in FUNCTIONS}
        self.sites: list[Site] = []
        for at, word in enumerate(self.code):
            if word >> 26 == 3:
                self._site(at, _JUMP, at_place.get((word & 0x03FFFFFF) << 2, _FAR), 0xFC000000)
        for name, place, rows in (("chooser", "table", ((4, 5),)), ("long", "value", ((0, 1),)),
                                  ("pointed", "value", ((1, 5),)), ("pointed", "pointers", ((2, 4),))):  # fmt: skip
            first = self.functions[name][0] // 4
            for upper, lower in rows:
                self._site(first + upper, _HIGH, place, 0xFFFF0000)
                self._site(first + lower, _LOW, place, 0xFFFF0000)

    def _site(self, at: int, kind: int, name: str, mask: int) -> None:
        self.code[at] &= mask
        self.sites.append((4 * at, kind, name))

    def at(self, name: str, word: int) -> int:
        return self.functions[name][0] + 4 * word

    def file(self, *, code: Mapping[int, int] | None = None, sites: Sequence[Site] | None = None,
             functions: Mapping[str, tuple[int, int]] | None = None, **options: int) -> bytes:  # fmt: skip
        words = [(code or {}).get(4 * at, word) for at, word in enumerate(self.code)]
        return object_file(words, functions or self.functions, self.sites if sites is None else sites, **options)


def _refused(run: Callable[[], object]) -> bool:
    try:
        run()
    except FormatError:
        return True
    return False


def run_archives() -> Results:
    layout = _layout()
    program = parse_program(elf(layout.data, []))
    functions = list_functions(program)
    source = _Source(layout)
    good = source.file()

    def names(*members: bytes) -> dict[str, object]:
        found = name_functions(program, functions, Library([parse_archive(archive(*members), "made.a")]))
        return {name: found["main", layout.places[name]] for name in FUNCTIONS}

    def is_named(name: str, *members: bytes) -> bool:
        return names(*members)[name].is_named

    def moved(name: str, word: int, to: str) -> list[Site]:
        """The sites with another target for one of them."""
        place = source.at(name, word)
        assert any(at == place for at, _, _ in source.sites)
        return [(at, kind, to if at == place else target) for at, kind, target in source.sites]

    def without(name: str, word: int) -> list[Site]:
        return [site for site in source.sites if site[0] != source.at(name, word)]

    right, bare = names(good), {name: (at, 0) for name, (at, _) in source.functions.items()}
    unsized = names(source.file(functions=bare, kind=0))
    renamed = {("another" if name == "long" else name): span for name, span in source.functions.items()}
    twin = source.file(functions=renamed, sites=[(a, k, "another" if n == "long" else n) for a, k, n in source.sites])

    def calls_of(name: str) -> list[int]:
        start, size = source.functions[name]
        return [(at - start) // 4 for at, kind, _ in source.sites if kind == _JUMP and 0 <= at - start < size]

    calls = calls_of("other")
    foreign = source.file(flags=0x20000001)
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root / "empty.a").write_bytes(b"")
        (root / "foreign.a").write_bytes(archive(foreign))
        nothing = not _refused(lambda: load_library(root))
        single = not _refused(lambda: load_library(root / "empty.a"))
        (root / "made.a").write_bytes(archive(good))
        in_folder = [build.name for build in load_library(root)] == ["made.a"]
    faults = {
        "another constant": is_named("long", source.file(code={source.at("long", 5): source.code[source.at("long", 5) // 4] ^ 1})),
        "a call without a relocation": is_named("other", source.file(sites=without("other", calls[0]))),
        "an address without its relocations": is_named(
            "long", source.file(sites=[s for s in source.sites if s[0] not in (source.at("long", 0), source.at("long", 1))])),
        "an upper half without a lower half": is_named("long", source.file(sites=without("long", 1))),
        "a lower half without an upper half": is_named("long", source.file(sites=without("long", 0))),
        "a field that is not supported": is_named("after", source.file(sites=[*source.sites, (source.at("after", 3), _PC16, _FAR)])),
        "a field on another register": is_named("long", source.file(code={source.at("long", 0): lui(V0, 0)})),
        "one name at two addresses": is_named("other", source.file(sites=moved("other", calls[0], "long"))),
        "two names at one address": is_named("pointed", source.file(sites=[
            (at, kind, "third" if at in (source.at("pointed", 1), source.at("pointed", 5)) else
             "third" if at in (source.at("pointed", 2), source.at("pointed", 4)) else name) for at, kind, name in source.sites])),
        "a call of a function whose code differs": is_named("other", source.file(sites=moved("other", calls[0], "after"))),
        "one name for code that two have": names(good, twin)["long"].how != AMBIGUOUS,
        "a name by code alone for a short function": is_named("small", object_file(
            [0x03E00008, layout.words[(layout.places["small"] - BASE) // 4 + 1]], {"small": (0, 8)}, [])),
        "an archive for another processor": not _refused(lambda: parse_archive(archive(foreign), "made.a")),
        "an archive that ends too early": not _refused(lambda: parse_archive(archive(good)[:-40], "made.a")),
        "an archive without functions": not _refused(
            lambda: parse_archive(archive(object_file([NOP] * 4, {}, [])), "made.a")),
        "a folder without a fitting archive": nothing,
        "an empty file": single,
    }  # fmt: skip
    controls = {
        "every long function gets its name": all(right[name].name == name for name in ("chooser", "long", "other", "pointed", "after")),
        "a short one gets its name from a caller": right["small"].name == "small",
        "every name that is given is right": all(match.name in ("", name) for name, match in right.items()),
        "functions without a size or a type": all(unsized[name].name == right[name].name for name in FUNCTIONS),
        "a callee whose code is in no archive": is_named("other", object_file(
            source.code[source.functions["other"][0] // 4 :][: source.functions["other"][1] // 4],
            {"other": (0, source.functions["other"][1])},
            [(at - source.functions["other"][0], kind, name) for at, kind, name in source.sites
             if 0 <= at - source.functions["other"][0] < source.functions["other"][1]])),
        "the fitting archives of a folder": in_folder,
    }  # fmt: skip
    return faults, controls
