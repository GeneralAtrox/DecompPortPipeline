"""What `dp.py verify` compares: the files it is given, or those that a project names.

A list of symbols gives a linked target its names, addresses and sizes. For an object that was split
from a linked file it only says which address each name has. Everything here is only read.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import NamedTuple

from core.cleanroom import assert_clean_room_path
from core.codec import loads_json, require
from core.onboard import OUTPUT, binary_key, open_binary
from core.onboard_symbols import SYMBOLS_SCHEMA
from core.schema import load_project
from formats import BinaryImage, FormatError, ObjectUnit, load_binary, load_object
from matching.linked_target import LinkedTarget
from symbols.debug_model import DebugExtraction, DebugFormatError
from symbols.map_reader import parse_map


@dataclass(frozen=True)
class SymbolTable:
    """Every (address, size) of each name; the size is 0 where it is not known."""

    known: dict[str, set[tuple[int, int]]]

    @classmethod
    def of(cls, rows: Iterable[tuple[str, int, int]]) -> SymbolTable:
        known: dict[str, set[tuple[int, int]]] = defaultdict(set)
        for name, va, size in rows:
            known[name].add((va, size))
        return cls(dict(known))

    @cached_property
    def addresses(self) -> dict[str, set[int]]:
        return {name: {va for va, _ in entries} for name, entries in self.known.items()}

    def size_of(self, name: str, va: int | None = None) -> int | None:
        """The size of `name`, at `va` if that is given; None where the list does not settle it."""
        sizes = {size for at, size in self.known.get(name, ()) if va in (None, at)}
        return (sizes.pop() or None) if len(sizes) == 1 else None


class Inputs(NamedTuple):
    target: ObjectUnit | LinkedTarget | BinaryImage
    compiled: ObjectUnit
    known: dict[str, set[tuple[int, int]]] | None  # for a target that is an object
    size: int | None


# --- lists of symbols -------------------------------------------------------------------------


def _assert_addresses(found: DebugExtraction, source: str) -> None:
    """Refuse lists that count from the start of a section or of the module, as those of a .rel do:
    two variables with one such offset are not at one address."""
    require(
        not any(note.startswith("va is an") for note in found.warnings),
        f"{source}: it gives offsets, not addresses",
    )
    if found.format_name not in ("symbols_txt", "mwcc_map"):
        return
    spans: dict[str, tuple[int, int]] = {}
    for symbol in found.symbols:
        low, high = spans.get(symbol.section, (symbol.va, symbol.va))
        spans[symbol.section] = min(low, symbol.va), max(high, symbol.va)
    ordered = sorted((low, high, section) for section, (low, high) in spans.items())
    for (_, high, one), (low, _, other) in zip(ordered, ordered[1:]):
        require(high <= low, f"{source}: {one} and {other} overlap, so it gives offsets in sections")


def _from_json(data: bytes, source: str, build: str | None) -> SymbolTable:
    """The names of one build in the `symbols.json` that `dp.py onboard` writes. It has no sizes."""
    content = loads_json(data)
    is_known = isinstance(content, dict) and content.get("schema") == SYMBOLS_SCHEMA
    require(is_known, f"{source}: not a symbols.json of `dp.py onboard`")
    builds = content["builds"]
    keys = [key for key in builds if build in (None, key)]
    keys = keys or [key for key, entry in builds.items() if entry["build"] == build]
    choice = ", ".join(keys or builds)
    require(bool(keys), f"{source} has no build {build!r}; it has {choice}")
    require(len(keys) == 1, f"{source} holds several programs; give one as --build: {choice}")
    return SymbolTable.of((row["name"], int(row["symbol_id"], 16), 0) for row in builds[keys[0]]["names"])


def parse_symbols(data: bytes, source: str, build: str | None = None) -> SymbolTable:
    if data.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"{"):
        try:
            return _from_json(data, source, build)
        except (KeyError, TypeError, AttributeError) as error:
            raise FormatError(f"{source}: damaged symbols.json: {error!r}") from None
    found = parse_map(data, source)
    _assert_addresses(found, source)
    return SymbolTable.of((symbol.name, symbol.va, symbol.size) for symbol in found.symbols)


def read_symbols(path: str | Path, build: str | None = None) -> SymbolTable:
    """A linker map, a `symbols.txt`, or one build of a `symbols.json`."""
    return parse_symbols(assert_clean_room_path(path).read_bytes(), str(path), build)


# --- a project's build --------------------------------------------------------------------------


def _project_symbols(root: Path, hint: str | None, key: str) -> SymbolTable:
    """The build's own list, which has sizes, else what `dp.py onboard` found last."""
    onboarded = root / OUTPUT / "symbols.json"
    if hint:
        try:
            return read_symbols(root / hint)
        except DebugFormatError:  # debug information of another kind, such as a PDB
            if not onboarded.is_file():
                raise
    require(onboarded.is_file(), f"{key}: no symbols_hint and no symbols.json; run dp.py onboard")
    return read_symbols(onboarded, key)


def project_inputs(
    project_json: str | Path, build_id: str | None, *, program: bool = True, symbols: bool = True
) -> tuple[BinaryImage | None, SymbolTable | None]:
    """The first program of a build and its symbols, each if it is wanted. The other builds, and
    the other programs of this one, are not read."""
    project = load_project(project_json)
    build = next((build for build in project.builds if build.id == build_id), None)
    choice = ", ".join(build.id for build in project.builds)
    wrong = f"no build {build_id!r} in the project" if build_id else "say which build with --build"
    require(build is not None, f"{wrong}; it has {choice}")
    root, image = Path(project_json).parent, None
    if program:
        binary = open_binary(root, build, 0)
        image = binary.image
        require(image is not None, f"{binary.key}: not a linked program that can be read")
    if not symbols:
        return image, None
    return image, _project_symbols(root, build.symbols_hint, binary_key(build, 0))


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
    image = table = None
    if project:
        image, table = project_inputs(project, build, program=not target, symbols=not symbols)
    if symbols:
        table = read_symbols(symbols, None if project else build)
    unit, found = load_object(compiled), load_target(target) if target else image
    if table is None:
        return Inputs(found, unit, None, size)
    if isinstance(found, ObjectUnit):
        return Inputs(found, unit, table.known, size)
    return Inputs(LinkedTarget(found, table.addresses), unit, None, size or table.size_of(name, va))
