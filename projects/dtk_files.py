"""The files that projects of the decomp-toolkit family share: configure.py's list of units,
symbols.txt, splits.txt and config.yml. They are only read, and configure.py is never run.
"""
from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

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


def _compiler(options: dict[str, ast.expr]) -> str | None:
    for key in ("compiler_version", "mw_version"):
        value = options.get(key)
        if value is not None and not (isinstance(value, ast.Constant) and value.value is None):
            return _label(value)
    return None


def _objects(lib: str, node: ast.AST, compiler: str | None) -> Iterator[ConfiguredUnit]:
    for call in ast.walk(node):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)):
            continue
        maker, words = call.func.id, [a.value for a in call.args[1:] if isinstance(a, ast.Constant)]
        if maker.endswith("Object") and words:
            name = "/".join(str(word).replace("\\", "/") for word in words)
            options = tuple(f"{k.arg}={ast.unparse(k.value)}" for k in call.keywords)
            override = _compiler({k.arg: k.value for k in call.keywords if k.arg})
            yield ConfiguredUnit(name, maker, ast.unparse(call.args[0]), lib, options, override or compiler)


def configured_project(root: Path) -> tuple[str | None, list[ConfiguredUnit]]:
    """The default compiler and units in configure.py. Library names need not be unique."""
    linker = None
    units = []
    for table in ast.walk(parse_configure(root)):
        if isinstance(table, ast.Assign) and isinstance(table.value, ast.Constant):
            if any(isinstance(t, ast.Attribute) and t.attr == "linker_version" for t in table.targets):
                linker = table.value.value if isinstance(table.value.value, str) else None
        if not isinstance(table, ast.Dict):
            continue
        entries = {k.value: v for k, v in zip(table.keys, table.values) if isinstance(k, ast.Constant)}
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
