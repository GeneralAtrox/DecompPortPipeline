"""A Win32 Visual C++ project as its own build describes it: `compile_commands.json`, and the linked
programs with the linker's maps beside them.

CMake, Ninja, Meson and Bear all write that database. It says of every source which compiler built
it and with which flags, so nothing here knows a game. All files are only read.
"""
from __future__ import annotations

import os
import re
import struct
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import cached_property, lru_cache
from pathlib import Path, PureWindowsPath

from core.cleanroom import assert_clean_room_path
from core.codec import load_json_file
from core.schema import PROJECT_SCHEMA, load_project
from projects.base import AdapterError
from symbols.readers.debug_model import DebugExtraction
from symbols.readers.map import parse_map

DATABASE, HINTS, SYMBOLS = "compile_commands.json", "project.json", "symbols.txt"
SOURCES = (".c", ".cc", ".cpp", ".cxx")
HEADERS = (".h", ".hh", ".hpp", ".hxx", ".inl")
_COMPILER = "cl.exe"
_SPACED = ("external:I", "imsvc", "FI", "I", "D", "U")  # their value may be a word of its own
_VALUED = (*_SPACED, "Fo", "Fd", "Fp", "Fa", "Fe", "Fm", "FR", "Fr", "Fi", "Yc", "Yu", "YX", "Yl", "Tp", "Tc")
_PROGRAMS = (".exe", ".dll")
_BUILDER_FOLDERS = frozenset(("cmakefiles", "_deps", ".git"))
_HOME = re.compile(r"^CMAKE_HOME_DIRECTORY:\w+=(.+)$", re.MULTILINE)
_MAP_TIME = re.compile(r"^\s*Timestamp is ([0-9a-f]+)", re.MULTILINE | re.IGNORECASE)
_I386 = 0x14C


# --- one command -------------------------------------------------------------------------------


def split_command(text: str) -> list[str]:
    """The words of a command as a program of Visual C++ gets them: a `\\` only escapes before a
    quote, and quotes may stand within a word."""
    words, word, at, quoted, begun = [], [], 0, False, False
    while at < len(text):
        slashes = len(text) - at - len(text[at:].lstrip("\\")) if text[at] == "\\" else 0
        at += slashes
        if slashes and text[at : at + 1] == '"':
            word.append("\\" * (slashes // 2))
            begun = True
            if slashes % 2:
                word.append('"')
                at += 1
            continue
        if slashes:
            word.append("\\" * slashes)
            begun = True
            continue
        if text[at] == '"':
            quoted, begun = not quoted, True
        elif text[at] in " \t\r\n" and not quoted:
            if begun:
                words.append("".join(word))
            word, begun = [], False
        else:
            word.append(text[at])
            begun = True
        at += 1
    return [*words, "".join(word)] if begun else words


def options_of(words: Iterable[str]) -> Iterator[tuple[str, str]]:
    """(option, value) of each flag, without its `/` or `-`. The value of `/I`, `/D` and the like may
    be the next word. An option without one is given whole, a file with an empty option."""
    given = iter(words)
    for word in given:
        if word[:1] not in ("/", "-") or len(word) < 2:
            yield "", word
            continue
        text = word[1:]
        if text.lower() == "link":  # all that follows is the linker's
            return
        name = next((one for one in _VALUED if text.startswith(one)), None)
        if name is None:
            yield text, ""
        elif text == name and name in _SPACED:
            yield name, next(given, "")
        else:
            yield name, text[len(name) :].strip('"')


@dataclass(frozen=True)
class CompileEntry:
    """One compile of the database. `spelled` is the source as the command names it, which is what
    `__FILE__` becomes. `flags` are the command's words without the compiler and the source."""

    source: Path
    directory: Path
    compiler: Path
    flags: tuple[str, ...]
    spelled: str
    output: str = ""

    @cached_property
    def options(self) -> tuple[tuple[str, str], ...]:
        return tuple(options_of(self.flags))

    def values(self, *names: str) -> tuple[str, ...]:
        return tuple(value for name, value in self.options if name in names)

    @property
    def defines(self) -> tuple[str, ...]:
        return self.values("D")

    @property
    def forced_includes(self) -> tuple[str, ...]:
        return self.values("FI")

    @property
    def pch(self) -> tuple[tuple[str, str], ...]:
        """How the project precompiles headers: (`Yu`, `Yc` or `YX`, the header)."""
        return tuple((name, value) for name, value in self.options if name in ("Yu", "Yc", "YX"))

    @cached_property
    def include_dirs(self) -> tuple[Path, ...]:
        """The folders in the order that they are searched. Those that are not there are left out."""
        named = (self.directory / text for text in self.values("I", "external:I", "imsvc"))
        found = (Path(os.path.normpath(path)) for path in named)
        return tuple(dict.fromkeys(path for path in found if path.is_dir()))

    @property
    def object_name(self) -> str:
        """The object's file name, as a map gives it."""
        named = next(iter(self.values("Fo")), "") or self.output
        name = "" if named.endswith(("/", "\\")) else PureWindowsPath(named).name
        return (name if "." in name else f"{self.source.stem}.obj").casefold()


def _entry(row: dict, base: Path) -> CompileEntry | None:
    """None for a command of another tool, such as the resource compiler."""
    folder = Path(os.path.normpath(base / str(row.get("directory") or ".")))
    words = list(map(str, row["arguments"])) if "arguments" in row else split_command(str(row["command"]))
    words = [one for word in words for one in _responses(word, folder)]
    at = next((i for i, w in enumerate(words) if PureWindowsPath(w).name.lower() in (_COMPILER, "cl")), None)
    source = Path(os.path.normpath(folder / str(row["file"])))
    if at is None or source.suffix.lower() not in SOURCES:
        return None
    flags, spelled = [], str(source)
    for word in words[at + 1 :]:
        name = word[3:].strip('"') if word[:3] in ("/Tp", "/Tc", "-Tp", "-Tc") else word
        if os.path.normcase(os.path.normpath(folder / name)) == os.path.normcase(source):
            spelled = name
            flags += [word[:2] + word[2].upper()] if name is not word else []  # `/Tpfile`: `/TP`
        else:
            flags.append(word)
    compiler = Path(os.path.normpath(folder / words[at]))
    compiler = compiler if compiler.suffix else compiler.with_suffix(".exe")
    return CompileEntry(source, folder, compiler, tuple(flags), spelled, str(row.get("output", "")))


def _responses(word: str, folder: Path) -> list[str]:
    """The words of an `@file`, in its place."""
    if not word.startswith("@") or not (path := folder / word[1:].strip('"')).is_file():
        return [word]
    data = assert_clean_room_path(path).read_bytes()
    return split_command(data.decode("utf-16" if data[:2] == b"\xff\xfe" else "utf-8", "replace"))


def read_database(path: Path) -> tuple[CompileEntry, ...]:
    """The C and C++ compiles by Visual C++ in a `compile_commands.json`."""
    return _database_as_of(path, path.stat().st_mtime_ns)


@lru_cache(maxsize=8)
def _database_as_of(path: Path, _changed_ns: int) -> tuple[CompileEntry, ...]:
    rows = load_json_file(assert_clean_room_path(path))
    if not isinstance(rows, list):
        raise AdapterError(f"{path} is no list of commands")
    try:
        found = tuple(filter(None, (_entry(row, path.parent) for row in rows)))
    except (KeyError, TypeError, AttributeError) as error:
        raise AdapterError(f"{path} has a command without a file or a text: {error!r}") from error
    if not found:
        raise AdapterError(f"{path} has no compile by {_COMPILER}")
    return found


# --- linked programs ---------------------------------------------------------------------------


def pe_stamp(path: Path) -> int | None:
    """The link time in a 32-bit x86 program's header, or None for any other file."""
    with open(assert_clean_room_path(path), "rb") as file:
        head = file.read(0x40)
        if len(head) < 0x40 or head[:2] != b"MZ":
            return None
        file.seek(struct.unpack_from("<I", head, 0x3C)[0])
        coff = file.read(12)
    if len(coff) < 12 or coff[:4] != b"PE\0\0" or struct.unpack_from("<H", coff, 4)[0] != _I386:
        return None
    return struct.unpack_from("<I", coff, 8)[0]


@dataclass(frozen=True)
class LinkedProgram:
    """A program and the file that names its addresses: the linker's map, or a `symbols.txt`."""

    path: Path
    symbols: Path | None = None

    @property
    def build_id(self) -> str:
        return re.sub(r"\W+", "_", self.path.stem)

    @property
    def is_mapped(self) -> bool:
        """Whether a linker's map names the addresses."""
        return self.symbols is not None and self.symbols.suffix.lower() == ".map"

    def extraction(self) -> DebugExtraction:
        if self.symbols is None:
            raise AdapterError(f"{self.path} has no map and no {SYMBOLS} beside it")
        return _extraction_as_of(self.symbols, self.symbols.stat().st_mtime_ns)

    @cached_property
    def objects(self) -> frozenset[str]:
        """The names of the objects that the map says are linked, without their libraries."""
        units = self.extraction().units if self.symbols else ()
        return frozenset(unit.rpartition(":")[2].casefold() for unit in units)

    def has_own_map(self) -> bool | None:
        """Whether the map is of this very link. None if one of the two doesn't say when it was."""
        text = "" if self.symbols is None else self.symbols.read_text("latin-1")[:4096]
        found, stamp = _MAP_TIME.search(text), pe_stamp(self.path)
        return int(found[1], 16) == stamp if found and stamp else None


@lru_cache(maxsize=8)
def _extraction_as_of(path: Path, _changed_ns: int) -> DebugExtraction:
    return parse_map(assert_clean_room_path(path).read_bytes(), path.name)


def _symbols_beside(program: Path, root: Path) -> Path | None:
    places = [program.with_suffix(".map"), Path(f"{program}.map"), program.with_name(SYMBOLS)]
    places += [root / "config" / program.stem / SYMBOLS, root / SYMBOLS]
    return next((path for path in places if path.is_file()), None)


def _linked_below(folder: Path, root: Path) -> list[LinkedProgram]:
    found = []
    for here, dirs, names in os.walk(folder):
        dirs[:] = sorted(name for name in dirs if name.lower() not in _BUILDER_FOLDERS)
        paths = (Path(here, name) for name in sorted(names) if name.lower().endswith(_PROGRAMS))
        for path in paths:
            if (symbols := _symbols_beside(path, root)) and pe_stamp(path) is not None:
                found.append(LinkedProgram(path, symbols))
    return found


# --- the project -------------------------------------------------------------------------------


@dataclass(frozen=True)
class MsvcLayout:
    """`root` is the source tree, from which the paths of units are given. It is the workspace unless
    that is only a build folder, or a folder whose project.json names a program built elsewhere."""

    name: str
    root: Path
    database: Path
    entries: tuple[CompileEntry, ...]
    programs: tuple[LinkedProgram, ...]
    hashes: tuple[tuple[Path, str], ...] = ()  # that project.json gives for the programs

    def unit_name(self, entry: CompileEntry) -> str | None:
        """None for a source outside of the tree."""
        try:
            return entry.source.relative_to(self.root).as_posix()
        except ValueError:
            return None

    def units_of(self, program: LinkedProgram) -> dict[str, CompileEntry]:
        """The compile of each unit that went into the program. A source may be compiled once for
        every program: the object that lies closest to this one is its own."""
        best: dict[str, tuple[int, dict[str, CompileEntry]]] = {}
        for entry in self.entries:
            name = self.unit_name(entry)
            if name is None or program.objects and entry.object_name not in program.objects:
                continue
            output = os.path.normcase(os.path.normpath(entry.directory / (entry.output or ".")))
            shared = len(os.path.commonprefix([
                Path(output).parts, Path(os.path.normcase(program.path)).parts
            ]))  # fmt: skip
            known = best.get(entry.object_name)
            if known is None or shared > known[0]:
                best[entry.object_name] = shared, {name: entry}
            elif shared == known[0]:
                known[1].setdefault(name, entry)
        return dict(sorted(pair for _, found in best.values() for pair in found.items()))

    @cached_property
    def header_roots(self) -> tuple[Path, ...]:
        """The folders of headers that the flags name inside the tree, the compilers' own left out."""
        homes = {compiler_home(entry.compiler) for entry in self.entries}
        found = Counter(path for entry in self.entries for path in entry.include_dirs)
        return tuple(
            path for path in sorted(found, key=lambda one: (-found[one], str(one)))
            if path.is_relative_to(self.root) and not any(path.is_relative_to(h) for h in homes)
        )  # fmt: skip


def compiler_home(compiler: Path) -> Path:
    """The folder with the compiler's `include`: above `bin`, or the compiler's own."""
    folder = compiler.parent
    return folder.parent if folder.name.lower() == "bin" and (folder.parent / "include").is_dir() else folder


def _databases(workspace: Path) -> Iterator[Path]:
    """In the workspace, up to two folders below it, and in a build folder beside it."""
    for pattern in (DATABASE, f"*/{DATABASE}", f"*/*/{DATABASE}"):
        yield from sorted(workspace.glob(pattern))
    for path in sorted(workspace.parent.glob(f"*/{DATABASE}")):
        if path.parent != workspace:
            try:
                entries = read_database(path)
            except AdapterError:  # of a neighbour that is no such project
                continue
            if sum(one.source.is_relative_to(workspace) for one in entries) * 2 > len(entries):
                yield path


def _source_tree(workspace: Path, database: Path, entries: tuple[CompileEntry, ...]) -> Path:
    if any(entry.source.is_relative_to(workspace) for entry in entries):
        return workspace
    cache = database.with_name("CMakeCache.txt")
    if cache.is_file() and (home := _HOME.search(cache.read_text("utf-8", errors="replace"))):
        return assert_clean_room_path(os.path.normpath(home[1].strip()))
    return assert_clean_room_path(os.path.commonpath([entry.source.parent for entry in entries]))


def read_layout(workspace: Path) -> MsvcLayout:
    """`workspace` is a source tree with a build in or beside it, a build folder, or a folder whose
    project.json names the program: the database is then looked for above that program."""
    workspace = Path(os.path.normpath(workspace))
    hint, name, programs, hashes = workspace / HINTS, workspace.name, [], []
    if hint.is_file() and (load_json_file(hint) or {}).get("schema") == PROJECT_SCHEMA:
        project = load_project(hint)
        name = project.name
        for build in project.builds:
            symbols = workspace / build.symbols_hint if build.symbols_hint else None
            for index, spec in enumerate(build.binaries):
                path = Path(os.path.normpath(workspace / spec.path))
                own = symbols if index == 0 and symbols else _symbols_beside(path, workspace)
                programs.append(LinkedProgram(path, own))
                hashes += [(path, spec.sha1)] if spec.sha1 else []
    above = (parent / DATABASE for program in programs for parent in program.path.parents)
    database = next((path for path in above if path.is_file()), None) or next(_databases(workspace), None)
    if database is None:
        raise AdapterError(f"{workspace} has no {DATABASE}, and none lies beside it")
    entries = read_database(database)
    root = _source_tree(workspace, database, entries)
    programs = programs or _linked_below(database.parent, root)
    layout = MsvcLayout(name, root, database, entries, tuple(programs), tuple(hashes))
    if hashes or hint.is_file():
        return layout
    most = sorted(programs, key=lambda one: -len(layout.units_of(one)))
    return MsvcLayout(name, root, database, entries, tuple(most), tuple(hashes))
