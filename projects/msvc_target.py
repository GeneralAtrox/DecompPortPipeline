"""The program that a unit has to match: its image, its names and where each function ends."""
from __future__ import annotations

import dataclasses
import re
from collections import defaultdict
from collections.abc import Callable, Collection, Iterator
from pathlib import PureWindowsPath

from core.schema import RelocSite
from formats import FormatError, ObjectUnit, load_binary
from formats.base import SymbolDef
from matching.linked_target import LinkedTarget
from matching.reloc_compare import is_real_name, stated_address, without_local_index
from projects.msvc_layout import LinkedProgram
from symbols.debug_model import DebugSymbol

FUNCTION_ALIGN = 16
_NOP, _INT3 = b"\x90", b"\xcc"  # what linkers and compilers fill the space between functions with
_ADDRESS = "IMAGE_REL_I386_DIR32"
# What MSVC 6 calls an unnamed namespace: the source's path and a number that no two compiles share.
_UNNAMED = re.compile(r"\?%([^@]*?)\d+(?=@)")
_NUMBERED = re.compile(r"_\$E\d+")  # the start-up functions of a file's own variables
_THE_MAP = ""


def steady_name(name: str) -> str:
    """The name without what differs from one compile, or one folder, to the next."""
    return _UNNAMED.sub(lambda found: "?%" + PureWindowsPath(found[1]).name.casefold(), name)


def with_steady_names(unit: ObjectUnit) -> ObjectUnit:
    if not any(_UNNAMED.search(symbol.name) for symbol in unit.symbols):
        return unit

    def steady(site: RelocSite) -> RelocSite:
        default = site.weak_default and steady_name(site.weak_default)
        return dataclasses.replace(site, weak_default=default)

    relocs = {index: tuple(map(steady, sites)) for index, sites in unit.relocs_by_section.items()}
    return _renamed(dataclasses.replace(unit, relocs_by_section=relocs), steady_name)


def _renamed(unit: ObjectUnit, rename: Callable[[str], str]) -> ObjectUnit:
    symbols = tuple(dataclasses.replace(s, name=rename(s.name)) for s in unit.symbols)
    relocs = {
        index: tuple(dataclasses.replace(s, target_name=rename(s.target_name)) for s in sites)
        for index, sites in unit.relocs_by_section.items()
    }
    return dataclasses.replace(unit, symbols=symbols, relocs_by_section=relocs)


def _object_of(symbol: DebugSymbol) -> str:
    return symbol.unit.rpartition(":")[2].casefold()


class MsvcTarget:
    """A linked program with every name that its map gives. A name may be at many addresses: each
    file has its own `static` of that name. Several names may be at one: the linker folds functions
    that have the same code."""

    def __init__(self, program: LinkedProgram) -> None:
        self.program = program
        self.image = load_binary(program.path, program.build_id)
        if self.image.arch != "x86_32":
            raise FormatError(f"{program.path} is for {self.image.arch}, not x86_32")
        self.symbols: dict[str, set[int]] = defaultdict(set)
        self._functions: dict[str, list[DebugSymbol]] = defaultdict(list)
        self._at: dict[int, DebugSymbol] = {}
        self.own: dict[str, dict[str, set[int]]] = defaultdict(lambda: defaultdict(set))
        for symbol in program.extraction().symbols:
            if name := steady_name(symbol.name):
                self.symbols[name].add(symbol.va)
                self.own[_object_of(symbol)][name].add(symbol.va)
                if symbol.kind == "func":
                    self._functions[name].append(symbol)
                    self._at.setdefault(symbol.va, symbol)
        # By name they are constants, even where a protector has made the section writable.
        sections = self.image.sections
        self.constants = {s.name: (s.va, len(s.data)) for s in sections if s.name == ".rdata"}

    @property
    def functions(self) -> Collection[str]:
        return self._functions.keys()

    def lacks(self, name: str) -> bool:
        """Whether the linker left a function out, as nothing calls it. A map names every function
        that is there, other lists of symbols need not."""
        is_map = self.program.symbols is not None and self.program.symbols.suffix.lower() == ".map"
        return is_map and steady_name(without_local_index(name)) not in self.symbols

    def place(self, name: str, object_name: str = "") -> tuple[int, int]:
        """(address, size) of a function. Where several files have one of that name, it is the one
        of the object `object_name`."""
        plain = steady_name(without_local_index(name))
        address = stated_address(plain)
        found = [self._at[address]] if address in self._at else self._functions.get(plain, [])
        if len({symbol.va for symbol in found}) > 1:
            found = [one for one in found if _object_of(one) == object_name.casefold()]
        if len({symbol.va for symbol in found}) != 1:
            many = "no address" if not found else f"{len(found)} addresses"
            raise FormatError(f"{plain} has {many} in {self.program.path.name}")
        return found[0].va, self._size(found[0])

    def same_code(
        self, unit: ObjectUnit, function: SymbolDef, object_name: str
    ) -> tuple[int, bytes, list[RelocSite]] | None:
        """(address, linked code, relocations from the function's start) if the program has the
        code of a compiled function, whatever that refers to."""
        try:
            va, size = self.place(function.name, object_name)
        except FormatError:
            return None
        section = next(one for one in unit.sections if one.index == function.section_index)
        last = function.offset + min(size, function.size) - 4
        sites = [
            dataclasses.replace(site, offset=site.offset - function.offset)
            for site in unit.relocs_by_section.get(section.index, ())
            if function.offset <= site.offset <= last
        ]
        linked, fields = self.image.read_va(va, size), [site.offset for site in sites]
        compiled = section.read(function.offset, function.size)
        return (va, linked, sites) if _without(linked, fields) == _without(compiled, fields) else None

    def with_stated_names(self, unit: ObjectUnit, object_name: str) -> ObjectUnit:
        """The unit with the address in the name of each start-up function. MSVC only numbers them,
        so its name is no proof of which one is meant, unless the code of that number is the same."""
        known = {}
        for symbol in unit.symbols:
            if _NUMBERED.fullmatch(symbol.name) and symbol.is_function and symbol.size:
                if found := self.same_code(unit, symbol, object_name):
                    known[symbol.name] = f"_$E_{found[0]:08X}"
        return _renamed(unit, lambda name: known.get(name, name)) if known else unit

    def _size(self, symbol: DebugSymbol) -> int:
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


class UnitTarget:
    """The program as one compiled unit sees it, which knows more of its own names than the map.

    A map leaves out the `static` variables. The linker places a section of an object in one piece
    though, so one address in it gives all of them. That address comes from a public variable beside
    them, or from the other functions of the unit that have the program's code. If they disagree,
    as MSVC 6 orders the variables of some units anew in every compile, a variable is only known
    where they refer to it. For the function that is compared its own references are no evidence.
    """

    def __init__(self, whole: MsvcTarget, unit: ObjectUnit, object_name: str) -> None:
        self._whole, self._unit = whole, unit
        self._own = whole.own.get(object_name.casefold(), {})
        self._object = object_name
        self._data = {
            section.index for section in unit.sections if not (section.executable or section.is_comdat)
        }
        self._symbols = {symbol.name: symbol for symbol in unit.symbols if self._is_data(symbol)}
        # {section, or name of a variable: {its address: who says so}}
        self._seen: dict[int | str, dict[int, set[str]]] = defaultdict(lambda: defaultdict(set))
        for witness, variable, address in (*self._by_map(), *self._by_code()):
            self._seen[variable.section_index][address - variable.offset].add(witness)
            self._seen[variable.name][address].add(witness)
        self._linked: dict[frozenset[tuple[int | str, int]], LinkedTarget] = {}

    def _is_data(self, symbol: SymbolDef) -> bool:
        return symbol.section_index in self._data

    def _by_map(self) -> Iterator[tuple[str, SymbolDef, int]]:
        for name, symbol in self._symbols.items():
            vas = self._own.get(name, ())
            if symbol.storage_class == "external" and len(vas) == 1:
                yield _THE_MAP, symbol, next(iter(vas))

    def _by_code(self) -> Iterator[tuple[str, SymbolDef, int]]:
        for function in self._unit.symbols:
            if not (function.is_function and function.size and function.section_index is not None):
                continue
            if (found := self._whole.same_code(self._unit, function, self._object)) is None:
                continue
            for site in found[2]:
                variable = self._symbols.get(site.target_name)
                if variable and site.kind == _ADDRESS:
                    field = found[1][site.offset : site.offset + 4]
                    yield function.name, variable, int.from_bytes(field, "little") - site.addend

    def for_function(self, name: str) -> LinkedTarget:
        known = {}
        for what, said in self._seen.items():
            others = [address for address, who in said.items() if who - {name}]
            if len(others) == 1:
                known[what] = others[0]
        key = frozenset(known.items())
        if key not in self._linked:
            self._linked[key] = self._with(known)
        return self._linked[key]

    def _with(self, known: dict[int | str, int]) -> LinkedTarget:
        local: dict[str, set[int]] = defaultdict(set)
        for symbol in self._unit.symbols:
            name = without_local_index(symbol.name)
            if symbol.storage_class != "static" or not is_real_name(name):
                continue
            if name in self._own:
                local[name] |= self._own[name]
            elif symbol.section_index in known:
                local[name].add(known[symbol.section_index] + symbol.offset)
            elif symbol.name in known:
                local[name].add(known[symbol.name])
        whole = self._whole
        return LinkedTarget(whole.image, {**whole.symbols, **local}, whole.constants)


def _without(code: bytes, fields: list[int]) -> bytes:
    """Code without what the linker writes and without the `nop`s after it."""
    blank = bytearray(code)
    for at in fields:
        blank[at : at + 4] = bytes(4)
    return bytes(blank).rstrip(_NOP)
