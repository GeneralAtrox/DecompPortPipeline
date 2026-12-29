"""The program that a unit has to match: its image, its names and where each function ends. Which of
its names a unit may know, and which of them are the unit's own."""
from __future__ import annotations

import bisect
import dataclasses
import re
from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Mapping
from functools import cached_property, lru_cache
from pathlib import PureWindowsPath

from core.schema import RelocSite
from formats import FormatError, ObjectUnit, load_binary
from formats.base import SymbolDef
from matching.reloc_compare import stated_address, without_local_index
from projects.msvc.layout import LinkedProgram
from symbols.readers.debug_model import DebugSymbol

FUNCTION_ALIGN = 16
_NOP, _INT3 = b"\x90", b"\xcc"  # what linkers and compilers fill the space between functions with
# What MSVC 6 calls an unnamed namespace: the source's path and a number that no two compiles share.
_UNNAMED = re.compile(r"\?%([^@]*?)\d+(?=@)")
_UNNAMED_TEXT = re.compile(rb"\?%([^@\0]*?)\d+(?=@)")
_UNNAMED_STEADY = re.compile(r"\?%[^@]*@")


def steady_name(name: str) -> str:
    """The name without what differs from one compile, or one folder, to the next."""
    return _UNNAMED.sub(lambda found: "?%" + PureWindowsPath(found[1]).name.casefold(), name)


def _steady_text(found: re.Match[bytes]) -> bytes:
    return b"?%" + PureWindowsPath(found[1].decode("latin-1")).name.casefold().encode("latin-1", "replace")


def _with_steady_records(unit: ObjectUnit) -> ObjectUnit:
    """The unit with such names left steady in the records of types too, which spell them out. Each
    record is alone in its section, and is as long as the number in it makes it. Those for a debugger are left alone:
    each says how long it is."""
    texts = {
        section.index: _UNNAMED_TEXT.sub(_steady_text, section.data) for section in unit.sections
        if section.is_comdat and not (section.executable or section.name.startswith(".debug"))
        and _UNNAMED_TEXT.search(section.data)
    }  # fmt: skip
    if not texts:
        return unit
    sections = tuple(
        dataclasses.replace(one, data=texts[one.index], size=len(texts[one.index])) if one.index in texts
        else one for one in unit.sections
    )  # fmt: skip
    symbols = tuple(
        dataclasses.replace(one, size=len(texts[one.section_index]) - one.offset)
        if one.section_index in texts and one.size else one for one in unit.symbols
    )  # fmt: skip
    return dataclasses.replace(unit, sections=sections, symbols=symbols)


def with_steady_names(unit: ObjectUnit) -> ObjectUnit:
    if not any(_UNNAMED.search(symbol.name) for symbol in unit.symbols):
        return unit

    def steady(site: RelocSite) -> RelocSite:
        default = site.weak_default and steady_name(site.weak_default)
        return dataclasses.replace(site, weak_default=default)

    unit = _with_steady_records(unit)
    relocs = {index: tuple(map(steady, sites)) for index, sites in unit.relocs_by_section.items()}
    return renamed(dataclasses.replace(unit, relocs_by_section=relocs), steady_name)


def renamed(unit: ObjectUnit, rename: Callable[[str], str]) -> ObjectUnit:
    symbols = tuple(dataclasses.replace(s, name=rename(s.name)) for s in unit.symbols)
    relocs = {
        index: tuple(dataclasses.replace(s, target_name=rename(s.target_name)) for s in sites)
        for index, sites in unit.relocs_by_section.items()
    }
    return dataclasses.replace(unit, symbols=symbols, relocs_by_section=relocs)


def _closeness(path: str, source: PureWindowsPath) -> int:
    """How many of the last parts of two paths are the same."""
    pairs = zip(reversed(PureWindowsPath(path).parts), reversed(source.parts))
    return next((n for n, (one, other) in enumerate(pairs) if one.casefold() != other.casefold()), 99)


def _object_of(symbol: DebugSymbol) -> str:
    return symbol.unit.rpartition(":")[2].casefold()


class MsvcTarget:
    """A linked program with every name that its map gives. A name may be at many addresses: each
    file has its own `static` of that name. Several names may be at one: the linker folds functions
    that have the same code, and the map then gives all of them the object of only one.

    `sources` are the paths of the program's units. A name in an unnamed namespace holds the path of
    its source, which may have been built in another folder: it belongs to the unit whose path is the
    most like it, and to none if there are several."""

    def __init__(self, program: LinkedProgram, sources: Iterable[PureWindowsPath] = ()) -> None:
        self.program = program
        self.image = load_binary(program.path, program.build_id)
        if self.image.arch not in ("x86_32", "x86_64"):
            raise FormatError(f"{program.path} is for {self.image.arch}, not x86_32 or x86_64")
        self._sources = tuple(dict.fromkeys(map(PureWindowsPath, sources)))
        self.symbols: dict[str, set[int]] = defaultdict(set)  # but for those in unnamed namespaces
        self.functions: dict[str, list[DebugSymbol]] = defaultdict(list)
        self.function_at: dict[int, DebugSymbol] = {}
        self.own: dict[str, dict[str, set[int]]] = defaultdict(lambda: defaultdict(set))
        self.unnamed: dict[PureWindowsPath | None, dict[str, set[int]]] = defaultdict(
            lambda: defaultdict(set)
        )
        variables: dict[int, tuple[str, int]] = {}
        for symbol in program.extraction().symbols:
            if not (name := steady_name(symbol.name)):
                continue
            if found := _UNNAMED.search(symbol.name):
                self.unnamed[self.source_named(found[1])][name].add(symbol.va)
            else:
                self.symbols[name].add(symbol.va)
                self.own[_object_of(symbol)][name].add(symbol.va)
            if symbol.kind == "func":
                self.functions[name].append(symbol)
                self.function_at.setdefault(symbol.va, symbol)
            else:
                # A map gives no sizes: what stands there is the distance to the next name.
                size = 1 if program.is_mapped else max(symbol.size, 1)
                variables[symbol.va] = _object_of(symbol), size
        self._variables = [(va, *variables[va]) for va in sorted(variables)]
        # By name they are constants, even where a protector has made the section writable.
        sections = self.image.sections
        self.constants = {s.name: (s.va, len(s.data)) for s in sections if s.name == ".rdata"}

    @lru_cache(maxsize=None)  # noqa: B019 - there are few programs, and few paths in each
    def source_named(self, path: str) -> PureWindowsPath | None:
        """The unit that the path in a name means, or None."""
        close = {source: _closeness(path, source) for source in self._sources}
        most = max(close.values(), default=0)
        best = [source for source, parts in close.items() if parts == most]
        return best[0] if most and len(best) == 1 else None

    def is_taken(self, va: int, size: int, object_name: str) -> bool:
        """Whether any of the `size` bytes from an address on is of a variable that the map names, or
        they lie between two of other objects where this one's can't be. The linker puts what an object
        has of a section in one piece."""
        at = bisect.bisect_left(self._variables, (va,))
        after = self._variables[at] if at < len(self._variables) else None
        if after and after[0] < va + max(size, 1):
            return True
        before = self._variables[at - 1] if at else None
        if before and before[0] + before[2] > va:
            return True
        if not (before and after) or self._may_lie_between(before[1], object_name.casefold(), after[1]):
            return False
        try:
            return self.image.section_at(before[0], 1) == self.image.section_at(after[0], 1)
        except FormatError:
            return False

    @cached_property
    def _link_order(self) -> dict[str, int]:
        """{object: where its first function is}. The linker lays out every section in the order in which
        it was given the objects."""
        found: dict[str, int] = {}
        for va in sorted(self.function_at):
            found.setdefault(_object_of(self.function_at[va]), va)
        return found

    def _may_lie_between(self, before: str, me: str, after: str) -> bool:
        """Whether an object's variables may stand between the last named one of an object and the first
        of another. A map names no `static` ones, so an object that has only such ones is known by the
        link order. Behind the last object's `.data` begins the first one's `.bss`. A `symbols.txt` names no
        objects, and then nothing says that it may not."""
        if me in (before, after) or not (before and after):
            return True
        first, own, last = (self._link_order.get(name) for name in (before, me, after))
        if before == after or None in (first, own, last):
            return False
        return first < own < last if first < last else own > first or own < last

    def is_named(self, va: int) -> bool:
        """Whether a variable that the map names starts at an address."""
        at = bisect.bisect_left(self._variables, (va,))
        return at < len(self._variables) and self._variables[at][0] == va

    def is_one_piece(
        self, first: int, last: int, object_name: str, own: Mapping[str, Collection[int]] | None = None
    ) -> bool:
        """Whether the map names no variable of another object from one address to another. One whose
        object nobody tells is another's if it is none of the names in `own`, where these are given."""
        start, end = (bisect.bisect_left(self._variables, (va,)) for va in (first, last + 1))
        rows = [row for row in self._variables[start:end] if row[1] != object_name.casefold()]
        if own is None or not rows:
            return not any(row[1] for row in rows)
        ours = {va for vas in own.values() for va in vas}
        return all(not row[1] and row[0] in ours for row in rows)

    def unit(self, object_name: str, source: PureWindowsPath | str) -> UnitNames:
        return UnitNames(self, object_name, PureWindowsPath(source))

    def size_of(self, symbol: DebugSymbol) -> int:
        """The function's size with all of the `nop`s that fill it up to 16 bytes, or with none.

        A map only tells where the next name starts, so what fills the space before that comes off:
        `int3` is the linker's and in no object, while a COMDAT of MSVC 6 holds its own `nop`s.
        """
        if symbol.size <= 0:
            raise FormatError(f"the size of {symbol.name} is not known")
        code = self.image.read_va(symbol.va, symbol.size)
        kept = len(code.rstrip(_INT3).rstrip(_NOP)) or len(code)
        rest = -(symbol.va + kept) % FUNCTION_ALIGN
        section = self.image.section_at(symbol.va, 1)
        is_there = symbol.va + kept + rest <= section.va + section.size
        if rest and is_there and self.image.read_va(symbol.va + kept, rest) == _NOP * rest:
            return kept + rest
        return kept


class UnitNames:
    """The program's names as one unit may know them: without those that only another file sees."""

    def __init__(self, whole: MsvcTarget, object_name: str, source: PureWindowsPath) -> None:
        self.whole, self.object_name, self._source = whole, object_name.casefold(), source
        unnamed = whole.unnamed.get(source, {})
        self.own: dict[str, set[int]] = {**whole.own.get(self.object_name, {}), **unnamed}
        self.symbols: dict[str, set[int]] = {**whole.symbols, **unnamed}

    def lacks(self, name: str) -> bool:
        """Whether the linker left a function out, as nothing calls it. A map names every function
        that is there, other lists of symbols need not."""
        return self.whole.program.is_mapped and steady_name(without_local_index(name)) not in self.symbols

    def place(self, name: str, is_static: bool = False) -> tuple[int, int]:
        """(address, size) of a function. Where several files have one of that name, it is this
        unit's. One that is known to be `static` is never that of another file."""
        plain, whole = steady_name(without_local_index(name)), self.whole
        address = stated_address(plain)
        if address in whole.function_at:
            found = [whole.function_at[address]]
        else:
            found = [one for one in whole.functions.get(plain, ()) if one.va in self.symbols.get(plain, ())]
        if is_static or len({symbol.va for symbol in found}) > 1:
            is_unnamed = _UNNAMED_STEADY.search(plain) is not None
            found = [one for one in found if is_unnamed or _object_of(one) == self.object_name]
        if len({symbol.va for symbol in found}) != 1:
            many = "no address" if not found else f"{len(found)} addresses"
            raise FormatError(f"{plain} has {many} in {whole.program.path.name}")
        return found[0].va, whole.size_of(found[0])

    def namesakes(self, name: str) -> list[tuple[int, int]]:
        """(address, size) of the functions of other files that have the name of a `static` one. The
        linker may have folded it with one of them, and the map then only names that one's file."""
        found = self.whole.functions.get(name, ()) if name not in self.own else ()
        return [(one.va, self.whole.size_of(one)) for one in {one.va: one for one in found}.values()]

    def same_code(self, unit: ObjectUnit, function: SymbolDef) -> tuple[int, int] | None:
        """(address, size) if the program has the code of a compiled function, whatever that refers
        to."""
        is_static = function.storage_class == "static"
        try:
            places = [self.place(function.name, is_static)]
        except FormatError:
            places = self.namesakes(without_local_index(function.name)) if is_static else []
        found = [place for place in places if self._has_code(unit, function, *place)]
        return found[0] if len(found) == 1 else None

    def _has_code(self, unit: ObjectUnit, function: SymbolDef, va: int, size: int) -> bool:
        section = next(one for one in unit.sections if one.index == function.section_index)
        last = function.offset + min(size, function.size) - 4
        fields = [
            site.offset - function.offset for site in unit.relocs_by_section.get(section.index, ())
            if function.offset <= site.offset <= last
        ]  # fmt: skip
        linked = self.whole.image.read_va(va, size)
        compiled = section.read(function.offset, function.size)
        return _without(linked, fields) == _without(compiled, fields)


def _without(code: bytes, fields: list[int]) -> bytes:
    """Code without what the linker writes and without the `nop`s after it."""
    blank = bytearray(code)
    for at in fields:
        blank[at : at + 4] = bytes(4)
    return bytes(blank).rstrip(_NOP)
