"""The text of a project's headers."""
from __future__ import annotations

import os
import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from functools import cached_property
from pathlib import Path
from typing import Iterator, Mapping, Sequence

from core.cleanroom import assert_clean_room_path

SOURCE_SUFFIXES = (".cpp", ".cc", ".cxx", ".c")
_WORD = re.compile(r"[A-Za-z_]\w*")
HEADER_SUFFIXES = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl", ".inc"})


def header_files(root: str | os.PathLike[str]) -> Iterator[Path]:
    """Every header below `root`, in a fixed order."""
    for folder, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names):
            if os.path.splitext(name)[1].lower() in HEADER_SUFFIXES:
                yield Path(folder, name)


def frozen_files(root: str | os.PathLike[str]) -> Iterator[Path]:
    """What a snapshot keeps of a folder: the headers, and files without a suffix, as the headers
    of the C++ library are."""
    for folder, dirs, names in os.walk(root):
        dirs.sort()
        is_hidden = any(part.startswith(".") for part in Path(folder).relative_to(root).parts)
        for name in sorted(names):
            suffix = os.path.splitext(name)[1].lower()
            if suffix in HEADER_SUFFIXES or not (suffix or is_hidden or name.startswith(".")):
                yield Path(folder, name)


def read_text(path: str | os.PathLike[str]) -> str:
    """A header's text with plain line ends."""
    data = Path(path).read_bytes().replace(b"\r\n", b"\n")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


class HeaderSources:
    """The text of every header below some folders. `changed` replaces the text of single files,
    by their full path, without touching the disk."""

    def __init__(
        self,
        roots: Sequence[str | os.PathLike[str]],
        changed: Mapping[Path, str] | None = None,
    ) -> None:
        self.roots = tuple(assert_clean_room_path(root) for root in roots)
        for root in self.roots:
            if not root.is_dir():
                raise NotADirectoryError(f"no folder of headers: {root}")
        paths = [path for root in self.roots for path in header_files(root)]
        with ThreadPoolExecutor(8) as pool:  # opening a new file takes long, reading it does not
            self.texts = dict(zip(paths, pool.map(read_text, paths)))
        self.texts |= changed or {}

    def with_changes(self, changed: Mapping[Path, str]) -> HeaderSources:
        other = object.__new__(HeaderSources)
        other.roots, other.texts = self.roots, {**self.texts, **changed}
        if other.texts.keys() == self.texts.keys():
            other._found = self._found
        return other

    @cached_property
    def _found(self) -> dict[tuple[str, Path | None], Path | None]:
        return {}

    @property
    def size(self) -> int:
        return sum(len(text.encode("utf-8")) for text in self.texts.values())

    @cached_property
    def words(self) -> dict[Path, frozenset[str]]:
        """The names in each file."""
        return {path: frozenset(_WORD.findall(text)) for path, text in self.texts.items()}

    @cached_property
    def by_tail(self) -> dict[str, list[Path]]:
        found = defaultdict(list)
        for path in self.texts:
            found[path.name.lower()].append(path)
        return found

    def find(self, name: str, near: Path | None = None) -> Path | None:
        """The file that `#include` means: beside the including one, below a root, or the only one
        whose path ends so."""
        key = name, near.parent if near else None
        if key not in self._found:
            self._found[key] = self._find(name, near)
        return self._found[key]

    def _find(self, name: str, near: Path | None) -> Path | None:
        wanted = name.replace("\\", "/").lower().lstrip("./")
        tails = self.by_tail.get(wanted.rsplit("/", 1)[-1], [])
        for folder in ([near.parent] if near else []) + list(self.roots):
            place = os.path.normcase(os.path.normpath(folder / name))
            for path in tails:
                if os.path.normcase(path) == place:
                    return path
        ending = [path for path in tails if path.as_posix().lower().endswith("/" + wanted)]
        return ending[0] if len(ending) == 1 else None

    @cached_property
    def _units(self) -> dict[str, list[Path]]:
        found = defaultdict(list)
        for root in self.roots:
            for folder, _, names in os.walk(root):
                for name in names:
                    if name.lower().endswith(SOURCE_SUFFIXES):
                        found[name.lower()].append(Path(folder, name))
        return found

    def find_unit(self, name: str) -> Path | None:
        """The only source file of that name, without its suffix, below the roots."""
        found = [path for suffix in SOURCE_SUFFIXES for path in self._units.get(name.lower() + suffix, [])]
        return found[0] if len(found) == 1 else None

    def relative(self, path: Path) -> str:
        """The path below its root, for messages and `#include` lines."""
        for root in self.roots:
            if path.is_relative_to(root):
                return path.relative_to(root).as_posix()
        return path.as_posix()
