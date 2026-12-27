"""What bw1-decomp's own files say of its builds, units and symbols. The checkout is only read.

`configure.py` is taken apart as text. Only its plain tables of source folders are evaluated, not the
script, which would write a new build.ninja.
"""
from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from core.schema import BinarySpec
from projects.base import AdapterError
from projects.dtk_files import (
    ConfiguredUnit,
    Symbol,
    hashed_objects,
    parse_configure,
    symbols_of,
    units_of_splits,
)

BW1_ROOT = Path("D:/bw1-decomp")
WINDOWS_BUILDS = ("BW1W100", "BW1W110", "BW1W120", "BW1W130", "BW1WCI")
MAC_BUILDS = ("BW1M110", "BW1M115", "BW1M119", "BW1MCI119")
PRIMARY = "BW1W120"
# What the game links but Lionhead did not write, as `ignored_unit_prefixes`: libraries with their
# sources below `src`, and those that are only linked, by the names of their folders and archives.
_LIBRARY_FOLDERS = tuple(
    "zlib/ GameSpy/ jpeg/ bink/ delayimp/ IFC/ MFC/ mpg123/ P5/ slim/ lib/".split()
)
_ARCHIVES = tuple(
    "d3d dinput dxguid directx libc libcmt libcpmt libcimt libircmt msvcrtd OLDNAMES amaths IFC22 "
    "qmixer LHJpeg".split()
)
# A DLL's own copy of a library is named below the DLL: `LHAudio/zlib/inflate.c`.
_MODULES = ("LHAudio", "LHDialog", "LHLog", "LHMultiplayer")
# The two files of `slim` and the one that configure.py counts to libjpeg lie among LHLib's own.
_AMONG_OURS = ("Lionhead/LHLib/ver5.0/LHJpeg", "Lionhead/LHLib/ver5.0/TbIME")
THIRD_PARTY = (
    *_LIBRARY_FOLDERS, *_ARCHIVES, *_AMONG_OURS,
    *(f"{module}/{folder}" for module in _MODULES for folder in _LIBRARY_FOLDERS),
)  # fmt: skip
_TABLES = frozenset(
    "VERSIONS OriginalDirectory SOURCE_TREES game library released_headers paths "
    "ORIGINAL_SOURCE_DIRECTORIES".split()
)
_BUILTINS = {"callable": callable, "str": str, "__build_class__": __build_class__}


def is_plain_game_code(unit: ConfiguredUnit) -> bool:
    """Compiled with the game's usual flags and precompiled header."""
    return unit.maker == "GameCodeObject" and not unit.options


def _names_of(node: ast.stmt) -> set[str]:
    if isinstance(node, ast.FunctionDef | ast.ClassDef):
        return {node.name}
    if isinstance(node, ast.Assign):
        return {target.id for target in node.targets if isinstance(target, ast.Name)}
    return set()


@dataclass(frozen=True)
class SourceTrees:
    """Where the original developers had each folder of `src`, in one build. `__FILE__` shows it."""

    folders: dict[str, str]  # folder below src -> original
    released_headers: str

    @property
    def game(self) -> str:
        return self.folders["Black"]


def source_trees(root: Path) -> dict[str, SourceTrees]:
    """configure.py's table of them, for each Windows build."""
    wanted = [node for node in parse_configure(root).body if _names_of(node) & _TABLES]
    if missing := _TABLES - {name for node in wanted for name in _names_of(node)}:
        raise AdapterError(f"configure.py has no {', '.join(sorted(missing))}")
    space: dict[str, object] = {"__builtins__": _BUILTINS, "__name__": "tables"}
    exec(compile(ast.Module(wanted, []), "configure.py", "exec"), space)  # tables, see _TABLES
    originals = space["ORIGINAL_SOURCE_DIRECTORIES"]
    return {
        build: SourceTrees(
            {folder: found.sources[build] for folder, found in originals.items()},
            originals["Black"].headers[build],
        )
        for build in WINDOWS_BUILDS
    }


def split_units(root: Path, build: str) -> list[str]:
    """The units that splits.txt gives an address range."""
    return units_of_splits(root / "config" / build / "splits.txt")


def read_symbols(root: Path, build: str) -> dict[str, Symbol]:
    """The main program's symbols by name."""
    return symbols_of(root / "config" / build / "symbols.txt")


def config_binaries(root: Path, build: str) -> list[tuple[str, str]]:
    """(path, SHA-1) of the binaries in a build's config.yml."""
    return hashed_objects(root / "config" / build / "config.yml")


def binary_specs(root: Path, build: str, retail: dict[str, str] | None = None) -> tuple[BinarySpec, ...]:
    """Pair each original with its own DTK lists. Windows config.yml describes a
    preprocessed EXE, while build.sha1 names the original with its original hash.
    Mac object names may identify a PEF fragment inside a resource fork.
    """
    folder = root / "config" / build
    config = folder / "config.yml"
    # Limit fields to the top level of each module. lib_objects has its own object keys.
    text = config.read_text(encoding="utf-8") if config.is_file() else ""
    main, _, modules = text.partition("\nmodules:")
    records = [main, *re.split(r"(?m)^- ", modules)[1:]]
    by_name, result = {}, []
    for i, record in enumerate(records):
        fields = dict(re.findall(r"(?m)^(?:  )?(name|object|hash|symbols|splits):[ \t]+(.+?)\s*$", record))
        fields = {key: value.strip("\"'") for key, value in fields.items()}
        if "object" not in fields:
            continue
        path = fields["object"]
        name = fields.get("name", Path(path).name.split(":")[-1]) if i else Path(path).name
        base = folder / name if i else folder
        symbols = str(root / fields["symbols"]) if "symbols" in fields else str(base / "symbols.txt")
        splits = str(root / fields["splits"]) if "splits" in fields else str(base / "splits.txt")
        if retail is None:
            container, separator, _ = path.partition(":")
            result.append(BinarySpec(name, str(root / container), fields["hash"].lower(), symbols, splits, bool(separator)))
        else:
            by_name[Path(path).name.lower() if i else ""] = symbols, splits
    for path, digest in (retail or {}).items():
        if not path.startswith("orig/"):
            continue
        key = "" if path.lower().endswith(".exe") else Path(path).name.lower()
        default = (str(folder / "symbols.txt"), str(folder / "splits.txt")) if not key else (None, None)
        result.append(BinarySpec(Path(path).name, str(root / path), digest, *by_name.get(key, default)))
    return tuple(result)


def original_files(strings: Iterable[str], trees: Iterable[SourceTrees]) -> dict[str, str]:
    """{path below the checkout: `__FILE__` string} for the strings that name a known folder."""
    folders = {(original.lower(), name) for tree in trees for name, original in tree.folders.items()}
    found = {}
    for text in strings:
        parent, _, name = text.replace("/", "\\").rpartition("\\")
        for original, folder in folders:
            if parent.lower() == original:
                found[f"src/{folder}/{name}"] = text
    return found
