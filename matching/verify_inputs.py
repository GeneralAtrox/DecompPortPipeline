"""What `dp.py verify` compares: the files it is given, or those that a project names.

A list of symbols gives a linked target its names, addresses, sizes and sections. For an object that
was split from a linked file it only says which place each name has. Everything here is only read.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import cache, cached_property
from pathlib import Path
from typing import Any, NamedTuple

from core.cleanroom import assert_clean_room_path
from core.codec import SchemaError, loads_json, require
from core.onboard.onboard import OUTPUT, Binary, binary_key, open_binary, placed
from core.onboard.symbols import SYMBOLS_SCHEMA
from core.schema import BuildSpec, load_project, project_path
from formats import BinaryImage, FormatError, ObjectUnit, load_binary, load_object
from formats.base import READ_ONLY_NAMES, WRITABLE_NAMES
from matching.address_proof import KnownSymbols, Place
from matching.linked_target import LinkedTarget
from matching.reloc_compare import is_named
from symbols.readers.debug_model import DebugExtraction, DebugSymbol
from symbols.readers.debug_readers import read_debug_file
from symbols.readers.map import parse_map

_MAPS = {"msvc_map", "mwcc_map", "sn_map", "symbols_txt", "smap", "vita_binmap"}
_ANCHORS = {"_SDA_BASE_", "_SDA2_BASE_"}  # they are 0x8000 into the section that they are listed in
_NO_SECTION = {"", "ABS"}
_BLANK = b"\xef\xbb\xbf \t\r\n"
_ADDRESS = re.compile(r"0x[0-9A-Fa-f]+")

Program = Callable[[], Binary]  # reads it, so it is called only where it is needed


@dataclass(frozen=True)
class SymbolTable:
    """Every place of each name; its size is 0 where that is not known. What has no name is under an
    empty one: it tells what is at a place, but not where a name is."""

    known: dict[str, set[Place]]

    @classmethod
    def of(cls, rows: Iterable[tuple]) -> SymbolTable:
        """`rows` are (name, address, size), and the kind and the section where they are known."""
        known: dict[str, set[Place]] = defaultdict(set)
        for name, *place in rows:
            known[name].add(Place(*place))
        return cls(dict(known))

    @cached_property
    def addresses(self) -> dict[str, set[int]]:
        named = ((name, places) for name, places in self.known.items() if is_named(name))
        return {name: {place.va for place in places} for name, places in named}

    @cached_property
    def sizes(self) -> set[tuple[int, str, int]]:
        """(address, name, size) of every symbol of known size."""
        rows = ((place, name) for name, places in self.known.items() for place in places)
        return {(place.va, name, place.size) for place, name in rows if place.size}

    @cached_property
    def sections(self) -> dict[str, tuple[int, int]]:
        """(address, size) of the sections known to be read-only or writable, as far as their symbols
        reach. Not of one that has a symbol of another section in between."""
        rows = {
            place for name, places in self.known.items() if name not in _ANCHORS
            for place in places if place.section not in _NO_SECTION
        }  # fmt: skip
        spans: dict[str, tuple[int, int]] = {}
        for place in rows:
            if place.size and place.section in READ_ONLY_NAMES | WRITABLE_NAMES:
                low, high = spans.get(place.section, (place.va, 0))
                spans[place.section] = min(low, place.va), max(high, place.va + place.size)
        return {
            name: (low, high - low) for name, (low, high) in spans.items()
            if not any(
                one.section != name and one.va < high and low < one.va + max(one.size, 1)
                for one in rows
            )
        }  # fmt: skip

    @cached_property
    def _sizes_at(self) -> dict[int, set[int]]:
        found: dict[int, set[int]] = defaultdict(set)
        for va, _, size in self.sizes:
            found[va].add(size)
        return found

    def size_of(self, name: str, va: int | None = None) -> int | None:
        """The size of `name`; None where the list does not settle it. At a given `va` it is that of
        whatever is there if `name` is not, as the target's name may be another one."""
        places = self.known.get(name, ())
        if va is None:
            sizes = {place.size for place in places}
        else:
            sizes = {place.size for place in places if place.va == va and place.size}
            sizes = sizes or self._sizes_at.get(va, set())
        return (next(iter(sizes)) or None) if len(sizes) == 1 else None


class Inputs(NamedTuple):
    target: ObjectUnit | LinkedTarget | BinaryImage
    compiled: ObjectUnit
    known: KnownSymbols | None  # for a target that is an object
    size: int | None


# --- lists of symbols -------------------------------------------------------------------------


def _is_anchor(symbol: DebugSymbol) -> bool:
    """Whether it is a value that the linker made, and nothing of the section that it is listed in."""
    by_linker = symbol.unit.casefold().startswith("linker")
    return not symbol.size and (by_linker or symbol.name in _ANCHORS)


def _assert_addresses(found: DebugExtraction, source: str) -> None:
    """Refuse lists that count from the start of a section or of the module, as those of a .rel do:
    two variables with one such offset are not at one address."""
    require(
        not any(note.startswith("va is an") for note in found.warnings),
        f"{source}: it gives offsets, not addresses",
    )
    if found.format_name not in ("symbols_txt", "mwcc_map"):
        return
    rows = sorted(
        (symbol.va, max(symbol.size, 1), symbol.section)
        for symbol in found.symbols
        if symbol.section not in _NO_SECTION and not _is_anchor(symbol)
    )
    starts: dict[str, int] = {}
    ends: dict[str, int] = {}
    # A section may lie between symbols of another one, but no byte is in two.
    for va, size, section in rows:
        for other, end in ends.items():
            if other != section and end > va:
                both = f"{other} and {section} overlap at {va:#x}"
                raise SchemaError(f"{source}: {both}, so it gives offsets in sections")
        starts.setdefault(section, va)
        ends[section] = max(ends.get(section, 0), va + size)
    for one in (section for section, va in starts.items() if va == 0):
        inside = [other for other, va in starts.items() if other != one and va < ends[one]]
        require(not inside, f"{source}: {one} starts at 0 and holds {inside}, so it gives offsets in sections")


def _table_of_map(found: DebugExtraction, source: str) -> SymbolTable:
    _assert_addresses(found, source)
    return SymbolTable.of((s.name, s.va, s.size, s.kind, s.section) for s in found.symbols)


def _names_of(entry: dict[str, Any], source: str) -> Iterable[tuple[str, int, int]]:
    names = entry.get("names")
    require(isinstance(names, list), f"{source}: damaged symbols.json: `names` is no list")
    for row in names:
        name, place = (row.get("name"), row.get("symbol_id")) if isinstance(row, dict) else (None, None)
        is_text = isinstance(name, str) and isinstance(place, str)
        is_sound = is_text and is_named(name) and _ADDRESS.fullmatch(place)
        require(bool(is_sound), f"{source}: damaged symbols.json: {str(row)[:80]} is no name at an address")
        yield name, int(place, 16), 0


def _is_json(source: str, start: bytes) -> bool:
    """By its name too, as a damaged file may not start like one."""
    return source.casefold().endswith(".json") or start.lstrip(_BLANK).startswith(b"{")


def _from_json(data: bytes, source: str, build: str | None, key: str | None) -> SymbolTable:
    """The names of one program in the `symbols.json` that `dp.py onboard` writes. It has no sizes."""
    try:
        content = loads_json(data)
    except (ValueError, RecursionError) as detail:  # also of text that is not UTF-8
        raise SchemaError(f"{source}: damaged symbols.json: {detail}") from None
    require(isinstance(content, dict), f"{source}: damaged symbols.json: it holds no object")
    is_known = content.get("schema") == SYMBOLS_SCHEMA
    require(is_known, f"{source}: not a symbols.json of `dp.py onboard`")
    builds = content.get("builds")
    is_sound = isinstance(builds, dict) and all(isinstance(one, dict) for one in builds.values())
    require(is_sound, f"{source}: damaged symbols.json: `builds` is no object of builds")
    wanted = [one for one in (key, build) if one is not None]
    keys = [one for one in wanted if one in builds][:1] if wanted else list(builds)
    if not keys and key in (None, build):
        keys = [one for one, entry in builds.items() if entry.get("build") == build]
    choice = ", ".join(keys or builds)
    require(bool(keys), f"{source} has no build {key or build!r}; it has {choice}")
    require(len(keys) == 1, f"{source} holds several programs; give one as --build: {choice}")
    return SymbolTable.of(_names_of(builds[keys[0]], source))


def parse_symbols(
    data: bytes, source: str, build: str | None = None, key: str | None = None
) -> SymbolTable:
    """The text of a map or a `symbols.txt`, or one build of a `symbols.json`. `key` is what the
    build's program is filed under, if it is one of several."""
    if _is_json(source, data):
        return _from_json(data, source, build, key)
    return _table_of_map(parse_map(data, source), source)


def read_symbols(
    path: str | Path, build: str | None = None, key: str | None = None,
    program: Program | None = None,
) -> SymbolTable:  # fmt: skip
    """What `parse_symbols` takes, or debug information, such as a PDB, of a `program`."""
    file = assert_clean_room_path(path)
    with open(file, "rb") as handle:
        is_json = _is_json(str(path), handle.read(4096))
    if is_json:
        return _from_json(file.read_bytes(), str(path), build, key)
    found = read_debug_file(file)
    if found.format_name in _MAPS:
        return _table_of_map(found, str(path))
    require(program is not None, f"{path}: {found.format_name} says nothing without its program; give --project")
    inside, note = placed(found, program())
    require(bool(inside), f"{path}: {note or 'no symbols'}")
    return SymbolTable.of((s.name, va, s.size, s.kind, s.section) for va, s in inside)


# --- a project's build --------------------------------------------------------------------------


def _chosen(
    root: Path, builds: Iterable[BuildSpec], wanted: str | None, target: str | None
) -> tuple[BuildSpec, int]:
    """The build that is `wanted`, and which of its programs: the `target` if it is one of them, else
    the one that `wanted` names, else the first."""
    places = [(build, i) for build in builds for i in range(len(build.binaries))]
    found = [one for one in places if wanted in (one[0].id, binary_key(*one))]
    choice = ", ".join(build.id for build in builds)
    wrong = f"no build {wanted!r} in the project" if wanted else "say which build with --build"
    require(bool(found), f"{wrong}; it has {choice}")
    build, index = found[0]
    if target is not None:
        same = Path(target).resolve()
        files = [(root / binary.path).resolve() for binary in build.binaries]
        if same in files and files[index] != same:
            index = files.index(same)
    return build, index


def project_inputs(
    project_json: str | Path, build_id: str | None, *, program: bool = True, symbols: bool = True,
    target: str | None = None, listed: str | None = None,
) -> tuple[BinaryImage | None, SymbolTable | None]:  # fmt: skip
    """One program of a build and its symbols, each if it is wanted. The other builds, and the other
    programs of this one, are not read. The symbols are those of `listed`, if it is given, else of the
    build's own list, which has sizes, else what `dp.py onboard` found last."""
    project_json = project_path(project_json)
    project, root = load_project(project_json), project_json.parent
    build, index = _chosen(root, project.builds, build_id, target)
    key, image = binary_key(build, index), None

    @cache
    def binary() -> Binary:
        return open_binary(root, build, index)

    if program:
        image = binary().image
        require(image is not None, f"{key}: not a linked program that can be read")
    if not symbols:
        return image, None
    if listed is None and build.function_inputs is not None and build.format == "pe" and target is None:
        from core.onboard.indexed_inputs import open_build
        indexed = open_build(root, build)[0].indexed
        return image, SymbolTable.of((r["name"], va, r["size"]) for va, r in indexed.items())
    hint = build.binaries[index].symbols_path or (build.symbols_hint if index == 0 else None)
    if listed is None and hint:
        listed = str(root / hint)
    if listed is None:
        onboarded = root / OUTPUT / "symbols.json"
        require(onboarded.is_file(), f"{key}: no symbols_hint and no symbols.json; run dp.py onboard")
        listed = str(onboarded)
    return image, read_symbols(listed, None if index else build.id, key, binary)


# --- both sides ---------------------------------------------------------------------------------


def load_target(path: str) -> ObjectUnit | BinaryImage:
    try:
        return load_object(path)
    except FormatError as not_object:
        try:
            return load_binary(path)
        except FormatError as not_binary:
            raise FormatError(f"{not_binary}; as an object: {not_object}") from None


def load_inputs(
    target: str | None, compiled: str, name: str, *, symbols: str | None = None,
    project: str | None = None, build: str | None = None, va: int | None = None,
    size: int | None = None,
) -> Inputs:  # fmt: skip
    """`name` is the function's name in the target. A `target` or `symbols` that is given wins over
    those of the project."""
    require(size is None or size > 0, f"--size {size}: a function has at least one byte")
    image = table = None
    if project:
        image, table = project_inputs(
            project, build, program=target is None, target=target, listed=symbols
        )
    elif symbols:
        table = read_symbols(symbols, build)
    unit, found = load_object(compiled), load_target(target) if target else image
    if table is None:
        return Inputs(found, unit, None, size)
    if isinstance(found, ObjectUnit):
        return Inputs(found, unit, table.known, size)
    linked = LinkedTarget(found, table.addresses, table.sections, sizes=table.sizes)
    return Inputs(linked, unit, None, table.size_of(name, va) if size is None else size)
