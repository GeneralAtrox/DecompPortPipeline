"""The donors that a project's `symbol_priors` name, for the cross-game stream.

A prior is another workspace with a project.json, a symbol library (`pdb-library-root/1`) or one
build of it on this machine, or `host:place` for a library on another machine. There `place` is an
absolute path or, as in `laptop2:lionhead/Some Game`, relative to the `pdb_library_root` that
machines.local.json gives for the host.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Callable

from arch import ArchError
from compilers.registry import RemoteMachine, load_machines
from core.cleanroom import CleanRoomViolation, is_remote
from core.codec import SchemaError
from core.filelock import write_json
from core.schema import PROJECT_SCHEMA
from formats import XexUnsupportedError, load_binary
from formats.base import BinaryImage, FormatError
from symbols.cross_game import Donor
from symbols.library_probes import MAX_FILE, probe_for
from symbols.symbol_library import (
    BuildFile,
    HostUnreachable,
    LibraryBuild,
    LibraryNames,
    SymbolLibrary,
)

MAX_BUILDS = 8  # of one prior; a whole library holds hundreds
_MAX_PROGRAMS = 3  # tried for each build
_DEBUG = ("msf7_pdb", "pdb2", "msvc_map", "psyq_sym")
_NOT_PROGRAMS = (*_DEBUG, "dotnet_portable_pdb", "sn_ps3_map", "breakpad_sym")
_NO_DONOR = (FormatError, ArchError, SchemaError, FileNotFoundError)

MakeDonor = Callable[[Path, str | None, LibraryNames | None], Donor]


class Priors:
    """`make_donor` reads a workspace: its project.json, the donor's engine if that is known, and
    the catalogue's names for it."""

    def __init__(self, root: Path, cache: Path, make_donor: MakeDonor) -> None:
        self._root, self._cache, self._make_donor = root, cache, make_donor
        self.donors: list[Donor] = []
        self.skipped: list[str] = []  # what could not be used, with the reason

    def read(self, priors: tuple[str, ...]) -> None:
        for prior in priors:
            if is_remote(prior):
                self._remote(prior)
            else:
                self._local(prior)

    def _skip(self, prior: str, reason: object) -> None:
        self.skipped.append(f"{prior}: {reason}")

    def _local(self, prior: str) -> None:
        path = self._root / prior
        if path.is_dir() and (path / "project.json").is_file():
            path /= "project.json"
        if path.name.lower() == "project.json" and path.is_file():
            self.donors.append(self._make_donor(path, None, None))
            return
        folder = path if path.is_dir() else path.parent
        is_library = path.is_dir() or path.name.lower() == "index.json"
        if is_library and (folder / "index.json").is_file():
            library = SymbolLibrary(os.path.abspath(folder))
            self._library(prior, library, library.select())
        else:
            self._skip(prior, "not a donor workspace (no project.json) and no symbol library")

    def _remote(self, prior: str) -> None:
        host, _, place = prior.partition(":")
        machines = load_machines(self._root)
        machine = next((m for m in machines if m.host == host.casefold()), None)
        if machine is None:
            self._skip(prior, f"machines.local.json does not describe {host}")
            return
        try:
            library, builds = _open_remote(machine, place)
            self._library(prior, library, builds)
        except (HostUnreachable, FileNotFoundError) as error:
            self._skip(prior, error)

    def _library(self, prior: str, library: SymbolLibrary, builds: list[LibraryBuild]) -> None:
        if not builds:
            self._skip(prior, "the symbol library has no such build")
        for build in builds[:MAX_BUILDS]:
            label = prior if len(builds) == 1 else f"{prior} {build.engine}/{build.build_id}"
            try:
                self.donors.append(self._library_donor(library, build))
            except (CleanRoomViolation, HostUnreachable):
                raise
            except _NO_DONOR as error:
                self._skip(label, error)
        if len(builds) > MAX_BUILDS:
            more = len(builds) - MAX_BUILDS
            self._skip(prior, f"{more} more builds were not read; name those that matter")

    def _library_donor(self, library: SymbolLibrary, build: LibraryBuild) -> Donor:
        """A build of the library as a workspace of its own, which is read like any other."""
        key = hashlib.sha256(f"{library.spec}|{build.folder}".encode()).hexdigest()[:16]
        cache = self._cache / key
        program, path, image = _program(library, build, cache)
        entry = {
            "id": build.build_id,
            "role": "target",
            "format": image.format_name,
            "arch": image.arch,
            "binaries": [{"name": program.name, "path": str(path)}],
        }
        content = {
            "schema": PROJECT_SCHEMA,
            "name": f"{build.engine}/{build.build_id}",
            "adapter": "symbol_library",
            "primary_build": build.build_id,
            "builds": [entry],
        }
        listed = library.names(build) or LibraryNames()
        if debug := _debug_file(library.files(build), program):
            entry["symbols_hint"] = str(library.fetch(build, debug, cache))
        cache.mkdir(parents=True, exist_ok=True)
        write_json(cache / "project.json", content)
        return self._make_donor(cache / "project.json", build.engine, listed)


def _open_remote(machine: RemoteMachine, place: str) -> tuple[SymbolLibrary, list[LibraryBuild]]:
    root, mount = machine.pdb_library_root, machine.pdb_library_mount
    probe = probe_for(machine.ssh or machine.host, machine.python, root, mount)
    if PureWindowsPath(place).is_absolute() or PurePosixPath(place).is_absolute():
        if root is None or not PureWindowsPath(place).is_relative_to(PureWindowsPath(root)):
            library = SymbolLibrary(f"{machine.host}:{place}", probe)
            return library, library.select()
        place = str(PureWindowsPath(place).relative_to(PureWindowsPath(root)))
    elif root is None:
        raise HostUnreachable(f"machines.local.json gives no pdb_library_root for {machine.host}")
    library = SymbolLibrary(f"{machine.host}:{root}", probe)
    return library, library.select("" if place == "." else place)


def _program(
    library: SymbolLibrary, build: LibraryBuild, cache: Path
) -> tuple[BuildFile, Path, BinaryImage]:
    """The build's main program: rather one with its own debug file, no DLL, and the largest."""
    files = library.files(build)
    candidates = [file for file in files if file.format not in _NOT_PROGRAMS]
    candidates.sort(
        key=lambda file: (
            _debug_file(files, file) is None,
            file.format == "unknown",
            file.name.lower().endswith(".dll"),
            -file.size,
        )
    )
    reasons = []
    for file in candidates[:_MAX_PROGRAMS]:
        if library.remote and file.size > MAX_FILE:
            reasons.append(f"{file.name} is too large to fetch")
            continue
        path = library.fetch(build, file, cache)
        try:
            return file, path, load_binary(path, build.build_id)
        except (FormatError, XexUnsupportedError) as error:
            reasons.append(f"{file.name}: {error}")
    raise FormatError(f"no program that can be read ({'; '.join(reasons) or 'none is listed'})")


def _debug_file(files: list[BuildFile], program: BuildFile) -> BuildFile | None:
    """The debug file with the program's name; a program database before a map."""
    stem = PureWindowsPath(program.path).stem.casefold()
    found = [
        file
        for file in files
        if file.format in _DEBUG and PureWindowsPath(file.path).stem.casefold() == stem
    ]
    return min(found, key=lambda file: _DEBUG.index(file.format), default=None)
