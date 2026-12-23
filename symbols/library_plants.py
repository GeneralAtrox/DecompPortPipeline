"""Symbol libraries on another machine that must not be read, and sound ones that must."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from core.cleanroom import MARKER, CleanRoomViolation
from core.codec import SchemaError
from core.stamp import short_temp_dir
from symbols.plant_report import PlantReport, judge_plants
from symbols.symbol_library import SymbolLibrary, pack_names

_ROOT = "D:/Library"
_SPEC = f"laptop2:{_ROOT}"
_BUILD = f"{_ROOT}/Games/engine/Game"
_PROGRAM = b"MZ planted"


class _Host:
    """A host with a library of one build. `links` lead from one path to another, `marked` are
    folders that hold the marker."""

    def __init__(self, links: dict[str, str] | None = None, marked: tuple[str, ...] = ()) -> None:
        self.links, self.marked, self.read = links or {}, marked, []
        self.program = _PROGRAM
        summary = {"engine": "engine", "build": "Game", "index": "engine/Game/index.json"}
        entry = {"kind": "collection", "folder": "Games", "index": "Games/index.json"}
        file = {
            "path": "game.exe", "format": "pe", "size": len(_PROGRAM),
            "sha256": hashlib.sha256(_PROGRAM).hexdigest(),
        }  # fmt: skip
        self.indexes = {
            f"{_ROOT}/index.json": {"schema": "pdb-library-root/1", "folders": [entry]},
            f"{_ROOT}/Games/index.json": {
                "schema": "crucible-pdb-library-summary/1", "builds": [summary],
            },
            f"{_BUILD}/index.json": {
                "schema": "crucible-pdb-library-index/1", "engine": "engine",
                "names_file": "names.txt.gz", "files": [file],
            },
        }  # fmt: skip

    def real_path(self, host: str, path: str) -> str:
        return self.links.get(path.replace("\\", "/"), path)

    def exists(self, host: str, path: str) -> bool:
        return path.replace("\\", "/") in {f"{folder}/{MARKER}" for folder in self.marked}

    def read_bytes(self, host: str, path: str) -> bytes:
        self.read.append(path)
        if path in self.indexes:
            return json.dumps(self.indexes[path]).encode()
        return pack_names([("M", "Room", "Update")]) if path.endswith(".gz") else self.program


def _names(host: _Host) -> bool:
    library = SymbolLibrary(_SPEC, host)
    (build,) = library.builds()
    try:
        return library.names(build) is not None
    except CleanRoomViolation:
        return False


def _fetches(host: _Host) -> bool:
    library = SymbolLibrary(_SPEC, host)
    (build,) = library.select("engine/Game")
    with short_temp_dir("library-plants") as temp:
        try:
            return library.fetch(build, library.files(build)[0], Path(temp)).is_file()
        except (CleanRoomViolation, SchemaError):
            return False


def run_library_plants() -> PlantReport:
    changed = _Host()
    changed.program = b"MZ another"
    faults = {
        "a file that links into a clean-room repository": _names(
            _Host({f"{_BUILD}/names.txt.gz": "D:/src/melee/names.txt.gz"})
        ),
        "a file that links into a marked folder": _names(
            _Host({f"{_BUILD}/names.txt.gz": "D:/src/kept/names.txt.gz"}, ("D:/src/kept",))
        ),
        "a program that links into a marked folder": _fetches(
            _Host({f"{_BUILD}/game.exe": "D:/src/kept/game.exe"}, ("D:/src",))
        ),
        "a file that the catalogue does not describe": _fetches(changed),
    }
    controls = {
        "names of a clean build": _names(_Host()),
        "a file that links to a clean folder": _names(
            _Host({f"{_BUILD}/names.txt.gz": "D:/store/names.txt.gz"})
        ),
        "a program of a clean build": _fetches(_Host()),
    }
    return judge_plants(faults, controls)
