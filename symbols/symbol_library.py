"""Read the catalogue of symbol files (`pdb-library-root/1`), here or on another machine.

The library is never written to, and nothing in it is run. Before anything is read, its place is
checked for clean-room repositories: every folder and every file, also where links lead. Another
machine can only be checked by asking it, which is what a `RemoteHostProbe` does
(`symbols.library_probes`): without a probe that confirms the absence of the marker, a remote path
is refused.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import os
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Iterator, Protocol

from core.cleanroom import (
    MARKER,
    CleanRoomViolation,
    assert_clean_room_input,
    assert_clean_room_path,
    is_remote,
    refuse_forbidden_names,
)
from core.codec import SchemaError, loads_json, require

ROOT_SCHEMA = "pdb-library-root/1"
SUMMARY_SCHEMAS = frozenset({"crucible-pdb-library-summary/1", "crucible-pdb-library-summary/2"})
BUILD_SCHEMA = "crucible-pdb-library-index/1"
_KINDS = frozenset("CSFME")
_MAX_NAMES = 4 << 30  # characters in an unpacked names.txt.gz; the largest has over half a billion


class HostUnreachable(ConnectionError):
    """The machine gave no answer at all, so nothing on it was read."""


class RemoteHostProbe(Protocol):
    """Read-only questions to another machine. Any error it raises refuses the path."""

    def real_path(self, host: str, path: str) -> str:
        """The path with links resolved."""

    def exists(self, host: str, path: str) -> bool: ...

    def read_bytes(self, host: str, path: str) -> bytes: ...


def _split_remote(spec: str) -> tuple[str, str]:
    host, _, path = spec.partition(":")
    return host.casefold(), path


def assert_remote_clean(spec: str, probe: RemoteHostProbe | None) -> None:
    """Refuse `host:path` unless the host itself confirms that no folder on the way holds the
    clean-room marker. No answer counts as a refusal."""
    refuse_forbidden_names(spec)
    host, path = _split_remote(spec)
    if probe is None:
        raise CleanRoomViolation(f"{spec}: nobody checked {host} for {MARKER}")
    if not PureWindowsPath(path).is_absolute() and not PurePosixPath(path).is_absolute():
        raise CleanRoomViolation(f"{spec} is not an absolute path")
    if ".." in PureWindowsPath(path).parts:
        raise CleanRoomViolation(f"{spec} goes up with '..'")
    try:
        places = {path, probe.real_path(host, path)}
        for place in places:
            refuse_forbidden_names(place)
            kind = PureWindowsPath if PureWindowsPath(place).drive else PurePosixPath
            for folder in (kind(place), *kind(place).parents):
                answer = probe.exists(host, str(folder / MARKER))
                if answer is not False:
                    raise CleanRoomViolation(f"{spec}: {host} did not rule out {folder / MARKER}")
    except (CleanRoomViolation, HostUnreachable):
        raise
    except Exception as error:
        raise CleanRoomViolation(f"{spec}: the check on {host} failed: {error}") from error


@dataclass(frozen=True)
class LibraryBuild:
    """One build of the library. `folder` is relative to the library's root."""

    build_id: str
    engine: str
    folder: str
    has_types: bool = False


@dataclass(frozen=True)
class BuildFile:
    """One file of a build. `path` is relative to the build's folder."""

    path: str
    format: str
    size: int
    sha256: str

    @property
    def name(self) -> str:
        return PureWindowsPath(self.path).name


@dataclass(frozen=True)
class LibraryNames:
    """Names of a build: its classes, and the members of each class or namespace."""

    classes: frozenset[str] = frozenset()
    members: dict[str, frozenset[str]] = field(default_factory=dict)

    def denies(self, qualified: str) -> bool:
        """True if the build lists members of the scope, but not this one."""
        scope, _, member = qualified.rpartition("::")
        return bool(scope and scope in self.members) and member not in self.members[scope]


class SymbolLibrary:
    def __init__(self, spec: str | os.PathLike[str], probe: RemoteHostProbe | None = None) -> None:
        self.spec, self._probe = os.fspath(spec).rstrip("\\/"), probe
        self.remote = is_remote(self.spec)
        self._cleared: set[str] = set()
        if self.remote:
            assert_remote_clean(self.spec, probe)
        else:
            self._root = assert_clean_room_input(Path.cwd(), self.spec)

    def _read(self, relative: str) -> bytes:
        parts = PureWindowsPath(relative).parts
        if not parts or ".." in parts or PureWindowsPath(relative).anchor or ":" in relative:
            raise SchemaError(f"{relative!r} is not a place inside the library")
        if self.remote:
            spec = "/".join((self.spec, *parts))
            if spec not in self._cleared:  # the file itself, which may be a link, and its folders
                assert_remote_clean(spec, self._probe)
                self._cleared.add(spec)
            return self._probe.read_bytes(*_split_remote(spec))
        return assert_clean_room_path(self._root.joinpath(*parts)).read_bytes()

    def _json(self, relative: str, schemas: frozenset[str]) -> dict[str, Any]:
        content = loads_json(self._read(relative))
        found = content.get("schema") if isinstance(content, dict) else None
        require(found in schemas, f"{relative}: unknown schema {found!r}")
        return content

    def builds(self) -> Iterator[LibraryBuild]:
        """The game builds that the catalogue lists."""
        root = self._json("index.json", frozenset({ROOT_SCHEMA}))
        for entry in _items(root, "folders", "index.json"):
            if entry.get("kind") != "collection":
                continue  # an engine's own builds, laid out differently
            folder = _text(entry, "folder", "index.json")
            index = _text(entry, "index", "index.json")
            yield from _summary(self._json(index, SUMMARY_SCHEMAS), folder, index)

    def select(self, place: str = "") -> list[LibraryBuild]:
        """The builds that `place` stands for: `engine/build`, an engine, or a build's folder.
        Without it, all that this folder holds, which may also be one collection or one build."""
        wanted = "/".join(PureWindowsPath(place).parts).casefold()
        if wanted:
            return [
                build
                for build in self.builds()
                if wanted in (f"{build.engine}/{build.build_id}".casefold(),
                              build.engine.casefold(), build.folder.casefold())  # fmt: skip
            ]
        content = self._json("index.json", SUMMARY_SCHEMAS | {ROOT_SCHEMA, BUILD_SCHEMA})
        if content["schema"] == ROOT_SCHEMA:
            return list(self.builds())
        if content["schema"] in SUMMARY_SCHEMAS:
            return list(_summary(content, ".", "index.json"))
        name = content.get("build") or PureWindowsPath(self.spec).name
        require(isinstance(name, str), "index.json: build must be a string")
        return [LibraryBuild(name, _text(content, "engine", "index.json"), ".")]

    def files(self, build: LibraryBuild) -> list[BuildFile]:
        index = f"{build.folder}/index.json"
        found = []
        for entry in _items(self._json(index, frozenset({BUILD_SCHEMA})), "files", index):
            size = entry.get("size", 0)
            require(type(size) is int and size >= 0, f"{index}: a file has a bad size")
            texts = [_text(entry, key, index) for key in ("path", "format", "sha256")]
            found.append(BuildFile(texts[0], texts[1], size, texts[2].lower()))
        return found

    def fetch(self, build: LibraryBuild, file: BuildFile, cache: Path) -> Path:
        """Where the file can be read here: its own place, or a copy in `cache` of a remote one.
        Either way it is the file that the catalogue describes."""
        relative = f"{build.folder}/{file.path}"
        kept = cache / file.sha256[:16] / file.name
        if self.remote and kept.is_file() and _sha256(kept.read_bytes()) == file.sha256:
            return kept
        data = self._read(relative)
        if _sha256(data) != file.sha256:
            raise SchemaError(f"{relative} is not the file that the catalogue describes")
        if not self.remote:
            return self._root.joinpath(*PureWindowsPath(relative).parts)
        kept.parent.mkdir(parents=True, exist_ok=True)
        part = kept.with_name(f"{kept.name}.part")
        part.write_bytes(data)
        os.replace(part, kept)
        return kept

    def names(self, build: LibraryBuild) -> LibraryNames | None:
        """None if the build has no list of names."""
        index = f"{build.folder}/index.json"
        content = self._json(index, frozenset({BUILD_SCHEMA}))
        require(content.get("engine") == build.engine, f"{index}: its engine is another")
        listed = content.get("names_file")
        if not listed:
            return None
        require(isinstance(listed, str), f"{index}: names_file must be a string")
        return parse_names(self._read(f"{build.folder}/{listed}"), listed)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _summary(content: dict[str, Any], folder: str, index: str) -> Iterator[LibraryBuild]:
    for build in _items(content, "builds", index):
        engine, name = _text(build, "engine", index), _text(build, "build", index)
        place = f"{folder}/{_text(build, 'index', index)}".rpartition("/")[0]
        yield LibraryBuild(name, engine, place, build.get("has_types") is True)


def _items(content: dict[str, Any], key: str, where: str) -> list[dict[str, Any]]:
    items = content.get(key)
    valid = isinstance(items, list) and all(isinstance(item, dict) for item in items)
    require(valid, f"{where}: {key} must be a list of objects")
    return items


def _text(entry: dict[str, Any], key: str, where: str) -> str:
    value = entry.get(key)
    require(isinstance(value, str) and bool(value), f"{where}: an entry has no {key}")
    return value


def parse_names(packed: bytes, where: str = "names.txt.gz") -> LibraryNames:
    """Rows of kind, scope and name. Only C and S rows may have a single value."""
    classes, members, size = set(), {}, 0
    rows = gzip.GzipFile(fileobj=io.BytesIO(packed))
    for number, line in enumerate(_lines(rows, where), 1):
        size += len(line)
        require(size <= _MAX_NAMES, f"{where}: larger than {_MAX_NAMES} bytes")
        if not line or line.startswith("#"):
            continue
        kind, *values = line.split("\t")
        require(kind in _KINDS and 1 <= len(values) <= 3, f"{where}:{number}: not a name")
        if kind in "CS":
            classes.add(values[0])
        elif kind == "M" and len(values) >= 2:
            members.setdefault(values[0], set()).add(values[1])
    return LibraryNames(
        frozenset(classes), {scope: frozenset(names) for scope, names in members.items()}
    )


def _lines(rows: gzip.GzipFile, where: str) -> Iterator[str]:
    try:
        for row in rows:
            yield row.decode("utf8").rstrip("\r\n")
    except (OSError, EOFError, zlib.error, UnicodeDecodeError) as error:
        raise SchemaError(f"{where}: {error}") from error


def pack_names(rows: list[tuple[str, ...]]) -> bytes:
    """The content of a names.txt.gz, for a snapshot or a fixture."""
    lines = ["# kind\tscope\tname", *("\t".join(row) for row in rows)]
    return gzip.compress("\n".join(lines).encode("utf8"), mtime=0)
