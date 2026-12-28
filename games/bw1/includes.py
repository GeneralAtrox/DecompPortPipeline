"""Which files a source of bw1-decomp reads through `#include`, all the way down, from the texts alone.

ninja does not know them: neither the compile rules nor the precompiled header have a depfile, so an edited header makes
nothing again. The compiler's search path is not asked. A name that does not stand beside its reader is every file of the
project whose path ends with it, and a guard around an `#include` does not hide it. So this may name a file that the
compiler did not read, and leaves out none of the project's that it did.
"""
from __future__ import annotations

import os
import re
from collections.abc import Collection, Iterable
from pathlib import Path

_INCLUDE = re.compile(r"^[ \t]*#[ \t]*include\b[ \t]*(?:\"([^\"\n]+)\"|<([^>\n]+)>)", re.MULTILINE)
_UPWARDS = re.compile(r"^(?:\.\.?/)+")
TREES = ("src", "include")


def _key(path: str) -> str:
    return path.replace("\\", "/").casefold()


class Includes:
    """`changed` are files of a change, by their path in the project. One that is gone is still found as if it were there,
    beside its reader or among all that answer to its name: that another file does so too is no proof that it was not read.
    That other file is found with it, as the one that the next compile reads."""

    def __init__(self, root: Path, changed: Collection[str] = ()) -> None:
        self.root = root
        self._times: dict[str, int | None] = {}
        self._names: dict[str, str] = {}
        self._gone: set[str] = set()
        self._read: dict[str, tuple[str, ...]] = {}
        self._below: dict[tuple[str, tuple[str, ...]], frozenset[str]] = {}
        self._lost: dict[str, frozenset[str]] = {}  # reader -> what it asks for and nothing answers to
        for tree in TREES:
            for folder, _, names in os.walk(root / tree):
                for name in names:
                    self._add(Path(folder, name).relative_to(root).as_posix())
        for name in changed:
            if _key(name).startswith(tuple(f"{tree}/" for tree in TREES)) and _key(name) not in self._names:
                self._gone.add(_key(name))
                self._add(name.replace("\\", "/"))
        self._by_name: dict[str, list[str]] = {}
        for key in self._names:
            self._by_name.setdefault(key.rpartition("/")[2], []).append(key)

    def _add(self, name: str) -> None:
        self._names[_key(name)] = name

    def name(self, key: str) -> str:
        return self._names[key]

    def written(self, key: str) -> int | None:
        """When the file was written; None if it is gone."""
        if key not in self._times:
            path = self.root / self._names[key]
            self._times[key] = path.stat().st_mtime_ns if key not in self._gone and path.is_file() else None
        return self._times[key]

    def changed_at(self, key: str) -> int:
        """When the file was written or, if it is gone, the latest time at which it can have gone: when a file last came to
        or went from its folder, or from the nearest one above that is still there."""
        if (written := self.written(key)) is not None:
            return written
        folder = (self.root / self._names[key]).parent
        while folder != self.root and not folder.is_dir():
            folder = folder.parent
        return folder.stat().st_mtime_ns

    def _named(self, name: str, reader: str, is_quoted: bool) -> list[str]:
        beside = _key(os.path.normpath(f"{reader.rpartition('/')[0]}/{name}"))
        is_beside = is_quoted and beside in self._names
        if is_beside and beside not in self._gone:
            return [beside]
        tail = _UPWARDS.sub("", _key(name))
        found = [key for key in self._by_name.get(tail.rpartition("/")[2], ()) if f"/{key}".endswith(f"/{tail}")]
        return [beside, *(key for key in found if key != beside)] if is_beside else found

    def _includes(self, key: str) -> tuple[str, ...]:
        if key not in self._read:
            text = ""
            if self.written(key) is not None:
                text = (self.root / self._names[key]).read_text(encoding="utf-8", errors="replace")
            found = [self._named(quoted or angled, key, bool(quoted)) for quoted, angled in _INCLUDE.findall(text)]
            if lost := self._without_file(found):
                self._lost[key] = lost
            self._read[key] = tuple(dict.fromkeys(one for named in found for one in named))
        return self._read[key]

    def _without_file(self, found: Iterable[Collection[str]]) -> frozenset[str]:
        return frozenset(key for named in found if self._gone.issuperset(named) for key in named)

    def lost(self, source: str, forced: Iterable[str] = ()) -> frozenset[str]:
        """Those of `below` that are gone and that an `#include` still asks for with no other file to answer: nothing that
        reads them can have been compiled since, whatever its time says."""
        start, forced = _key(source), tuple(forced)
        readers = self.below(source, forced) | {start}
        named = self._without_file(self._named(name, start, True) for name in forced)
        return named.union(*(lost for reader, lost in self._lost.items() if reader in readers))

    def below(self, source: str, forced: Iterable[str] = ()) -> frozenset[str]:
        """The keys of all that a source reads, itself left out. `forced` are the names given with /FI."""
        start, forced = _key(source), tuple(forced)
        if (start, forced) not in self._below:
            found: set[str] = set()
            left = [key for name in forced for key in self._named(name, start, True)]
            left += self._includes(start) if start in self._names else ()
            while left:
                key = left.pop()
                if key not in found:
                    found.add(key)
                    left += self._includes(key)
            self._below[start, forced] = frozenset(found - {start})
        return self._below[start, forced]
