"""What the headers of the development kit have by themselves, and what a source makes of them.

Only the kit's own headers are read for that, in the order in which the project includes them, and
without a word of the project. A macro of the project could put anything into them.
"""
from __future__ import annotations

import threading
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from compilers.x360_drivers import Stage, unit_name
from formats.object_unit import ObjectUnit
from matching.multi_ver import CompileError
from projects.x360_preprocessed import Chunk, KitLine, Preprocessed, chunks_of, kit_headers, kit_lines, project_text
from projects.x360_vectors import MACRO_FORM, UNNAMED, with_vectors

_MADE = ("$", "??_C@")
_MOST_KEPT = 48
Contents = tuple[bytes, tuple, tuple]  # of a variable, what its addresses lead to, and how it is kept

_kept: dict[tuple, object] = {}  # what the kit has does not change while this runs
_lock = threading.Lock()


def _once(key: tuple, make: Callable[[], object]):
    with _lock:
        if key in _kept:
            return _kept[key]
    made = make()
    with _lock:
        while len(_kept) >= _MOST_KEPT:
            del _kept[next(iter(_kept))]
        return _kept.setdefault(key, made)


def contents_of(unit: ObjectUnit, name: str, depth: int = 3) -> Contents:
    """What a variable holds. A string that it leads to has another name in every object."""
    symbols = {symbol.name: symbol for symbol in unit.symbols}
    sections, symbol, sites = {section.index: section for section in unit.sections}, symbols[name], []
    if symbol.section_index is None:
        return bytes(symbol.size), (), (symbol.storage_class,)
    section = sections[symbol.section_index]
    for site in unit.relocs_by_section.get(section.index, ()):
        if not 0 <= site.offset - symbol.offset < symbol.size:
            continue
        other, there = symbols.get(site.target_name), site.target_name
        if other and other.section_index is not None and other.name.startswith(_MADE) and depth:
            there = contents_of(unit, other.name, depth - 1)
        sites.append((site.offset - symbol.offset, site.kind, there, site.addend))
    kept = symbol.storage_class, section.name, section.is_comdat
    return section.read(symbol.offset, symbol.size), tuple(sites), kept


class Kit:
    """The kit's headers alone, with the flags of the project. Where they cannot be compiled so,
    nothing is theirs."""

    def __init__(self, stage: Stage, headers: Sequence[str], flags: Sequence[str], is_c: bool) -> None:
        self._stage, self._flags, self._is_c = stage, [flag for flag in flags if flag != "/GL"], is_c
        self._source = "".join(f'#include "{path}"\n' for path in headers)
        self._key = stage.compiler, tuple(self._flags), self._source, is_c

    def lines(self, before: str = "") -> frozenset[KitLine]:
        """What the compiler reads of the headers, behind some directives."""

        def make() -> frozenset[KitLine]:
            try:
                return frozenset(kit_lines(_chunks(self._stage, before + self._source, self._flags, {}, self._is_c)))
            except CompileError:
                return frozenset()

        return _once(("lines", before, *self._key), make) if self._source else frozenset()

    @property
    def variables(self) -> Mapping[str, Contents]:
        def make() -> dict[str, Contents]:
            try:
                unit = self._stage.compile(self._source, self._flags, {}, is_c=self._is_c).unit()
            except CompileError:
                return {}
            return {
                symbol.name: contents_of(unit, symbol.name)
                for symbol in unit.symbols if symbol.storage_class != "section" and symbol.size
            }  # fmt: skip

        return _once(("variables", *self._key), make) if self._source else {}


def _chunks(
    stage: Stage, source: str, flags: Sequence[str], headers: Mapping[str, str], is_c: bool, unit: str = "unit"
) -> list[Chunk]:
    text = stage.preprocess(source, flags, headers, is_c, unit)

    def name_of(file: str) -> tuple[str, bool]:
        name, is_project = stage.name_of(file)
        return (name, False) if is_project else (str(Path(name)).casefold(), True)

    return chunks_of(text, name_of)


def _has_vector_macros(chunks: Sequence[Chunk]) -> bool:
    """Whether the kit's own header with the vector intrinsics was read, and has the macros of 14.00."""
    files = {chunk.file for chunk in chunks if chunk.is_kit and Path(chunk.file).name == "vectorintrinsics.h"}
    return any(MACRO_FORM.search(Path(file).read_text("latin-1")) for file in files)


def preprocessed(
    stage: Stage, source: str, flags: Sequence[str], headers: Mapping[str, str], is_c: bool, number: int = 0
) -> tuple[Preprocessed, Kit]:
    """The project's text of the unit with this number as the compiler reads it, and the kit that it
    uses. Raises CompileError."""
    flags, unit = [flag for flag in flags if flag != "/GL"], unit_name(number)

    def make() -> tuple[Preprocessed, list[str]]:
        chunks = _chunks(stage, source, flags, headers, is_c, unit)
        included = kit_headers(chunks)
        lines = Kit(stage, included, flags, is_c).lines()
        path = f"{unit}.{'c' if is_c else 'cpp'}"
        read = project_text(path, chunks, lines)
        if _has_vector_macros(chunks) and "__vector4" in read.names:
            behind = f'{UNNAMED}#line 1 "{path}"\n{source}'
            named = [chunk for chunk in _chunks(stage, behind, flags, headers, is_c, unit) if not chunk.is_kit]
            read = with_vectors(read, project_text(path, named, ()))
        return read, included

    text, included = _once(("text", stage.compiler, tuple(flags), source, tuple(headers.items()), is_c, unit), make)
    return text, Kit(stage, included, flags, is_c)
