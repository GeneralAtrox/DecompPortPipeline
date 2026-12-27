"""The files that projects of the decomp-toolkit family share: configure.py's list of units,
symbols.txt, splits.txt and config.yml. They are only read, and configure.py is never run.
"""
from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TypeGuard

from projects.base import AdapterError, read_input

_SYMBOL = re.compile(
    r"^(?P<name>\S+) = (?P<section>[^:]+):0x(?P<va>[0-9A-Fa-f]+); // type:(?P<type>\w+)"
    r"(?: size:0x(?P<size>[0-9A-Fa-f]+))?",
    re.MULTILINE,
)
_SPLIT_UNIT = re.compile(r"^([^\s:][^:\n]*):\s*$", re.MULTILINE)


@dataclass(frozen=True)
class ConfiguredUnit:
    """One line of configure.py's list. `options` are its keyword arguments as they are written."""

    name: str
    maker: str
    state: str
    lib: str
    options: tuple[str, ...] = ()
    compiler: str | None = None  # object override or its enclosing library's compiler

    @property
    def is_source(self) -> bool:
        return self.name.endswith((".c", ".cpp"))


@dataclass(frozen=True)
class Symbol:
    va: int
    size: int
    is_function: bool


def parse_configure(root: Path) -> ast.Module:
    try:
        return ast.parse(read_input(root / "configure.py"))
    except SyntaxError as error:
        raise AdapterError(f"configure.py does not parse: {error}") from None


def _label(node: ast.expr) -> str:
    """Keep a computed name as source text without running configure.py."""
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ast.unparse(node)


def _is_mapping(node: ast.AST) -> TypeGuard[ast.Dict | ast.Call]:
    return isinstance(node, ast.Dict) or (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict"
    )


def _entries(node: ast.Dict | ast.Call) -> dict[str, ast.expr]:
    """Expand literal ** mappings in source order without evaluating computed keys or values."""
    pairs = zip(node.keys, node.values) if isinstance(node, ast.Dict) else (
        (kw.arg, kw.value) for kw in node.keywords
    )
    entries = {}
    for key, value in pairs:
        if key is None and _is_mapping(value):
            entries.update(_entries(value))
        elif isinstance(key, str):
            entries[key] = value
        elif isinstance(key, ast.Constant) and isinstance(key.value, str):
            entries[key.value] = value
    return entries


def _compiler(options: dict[str, ast.expr], inherited: str | None = None) -> str | None:
    for key in ("compiler_version", "mw_version"):
        match options.get(key):
            case None | ast.Constant(value=None):
                continue
            case ast.Attribute(value=ast.Name(id="config"), attr="linker_version"):
                return None  # Explicitly select the project default, even inside a library.
            case value:
                return _label(value)
    return inherited


def _objects(lib: str, node: ast.AST, compiler: str | None) -> Iterator[ConfiguredUnit]:
    for call in ast.walk(node):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)):
            continue
        maker, words = call.func.id, [a.value for a in call.args[1:] if isinstance(a, ast.Constant)]
        if maker.endswith("Object") and words:
            name = "/".join(str(word).replace("\\", "/") for word in words)
            options = tuple(ast.unparse(k) for k in call.keywords)
            selected = _compiler(_entries(call), compiler)
            yield ConfiguredUnit(name, maker, ast.unparse(call.args[0]), lib, options, selected)


def configured_project(root: Path) -> tuple[str | None, list[ConfiguredUnit]]:
    """The default compiler and units in configure.py. Library names need not be unique."""
    linker = None
    units = []
    unpacked = set()
    for table in ast.walk(parse_configure(root)):
        if isinstance(table, ast.Assign) and isinstance(table.value, ast.Constant):
            if any(isinstance(t, ast.Attribute) and t.attr == "linker_version" for t in table.targets):
                linker = table.value.value if isinstance(table.value.value, str) else None
        # Mark ** operands before skipping their parent, even for nested unpacks.
        if isinstance(table, ast.Dict):
            unpacked.update(v for k, v in zip(table.keys, table.values) if k is None)
        elif isinstance(table, ast.keyword) and table.arg is None:
            unpacked.add(table.value)
        if table in unpacked or not _is_mapping(table):
            continue
        entries = _entries(table)
        if "lib" in entries and "objects" in entries:
            units += _objects(_label(entries["lib"]), entries["objects"], _compiler(entries))
    if not units:
        raise AdapterError("configure.py lists no units")
    return linker, units


def configured_units(root: Path) -> list[ConfiguredUnit]:
    """The units of configure.py's libraries, in its order."""
    return configured_project(root)[1]


def units_of_splits(path: Path) -> list[str]:
    """The units that a splits.txt gives an address range."""
    return [name for name in _SPLIT_UNIT.findall(read_input(path)) if name != "Sections"]


def symbols_of(path: Path) -> dict[str, Symbol]:
    """A symbols.txt by name. Of a name that stands there twice the first is taken."""
    found: dict[str, Symbol] = {}
    for match in _SYMBOL.finditer(read_input(path)):
        size = int(match["size"] or "0", 16)
        entry = Symbol(int(match["va"], 16), size, match["type"] == "function")
        found.setdefault(match["name"], entry)
    return found


def symbol_vas_of(path: Path) -> dict[str, set[int]]:
    """All addresses of each name in a symbols.txt. A constant that a header puts into many files is
    there once for each of them."""
    found: dict[str, set[int]] = {}
    for match in _SYMBOL.finditer(read_input(path)):
        found.setdefault(match["name"], set()).add(int(match["va"], 16))
    return found


def hashed_objects(path: Path) -> list[tuple[str, str]]:
    """(path, SHA-1) of the binaries in a config.yml, as it spells them."""
    text = read_input(path)
    paths = re.findall(r"^[\s-]*object:\s*(.+?)\s*$", text, re.MULTILINE)
    hashes = re.findall(r"^[\s-]*hash:\s*([0-9a-fA-F]{40})\s*$", text, re.MULTILINE)
    if not paths or len(paths) != len(hashes):
        raise AdapterError(f"{path}: {len(paths)} objects, {len(hashes)} hashes")
    return list(zip([name.strip("\"'") for name in paths], [digest.lower() for digest in hashes]))
