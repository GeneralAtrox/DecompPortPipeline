"""Keep a frozen compile inside its snapshot: which folders and files it may read headers from.

A file that is not there is no way out: nothing can be read from it. That is looked at again before
every compile. A folder that the compiler gets shown under another path (`CL6_MAP`) counts as the
one that it really is.
"""
from __future__ import annotations

import ntpath
import os
import re
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from core.cxx.c_phases import Reading, is_risky, risky_readings
from core.short_root import DEFAULT_SHORT_ROOT

_JOINED = re.compile(r"([-/]I|[-/]external:I|[-/]imsvc|-isystem|-iquote|-idirafter)[ =]*(.*)", re.DOTALL)
_SPACED = re.compile(r"(-ir?)(?: +(.*))?", re.DOTALL)  # CodeWarrior's; `-inline` is something else
_FORCED = re.compile(r"[-/](?:FI|Yu)(.+)", re.DOTALL)
_SEARCHED = ("INCLUDE", "EXTERNAL_INCLUDE", "MWCINCLUDES")
# Every compile has its source in a folder of this kind, so `..` leads to the same place from all.
ANY_TEMP = Path(DEFAULT_SHORT_ROOT, "dp-00000000")


class EscapeError(ValueError):
    """Something would be read from outside the snapshot."""


def change_folders(flags: Iterable[str], change: Callable[[str], str | None]) -> tuple[str, ...]:
    """The flags with every include folder replaced, or left out where `change` gives None. Each
    folder becomes a flag of its own behind its option."""
    result, option = [], None
    for flag in flags:
        if option is None:
            match = _JOINED.fullmatch(flag) or _SPACED.fullmatch(flag)
            if not match:
                result.append(flag)
                continue
            option, value = match[1], (match[2] or "").strip(" \"'")
            if not value:
                continue
        else:
            value = flag.strip(" \"'")
        if value == "-":  # `-I-` only divides the list
            result.append(f"{option}-")
        elif (new := change(value)) is not None:
            result += [option, new]
        option = None
    return tuple(result)


def absolute_folders(flags: Iterable[str], base: Path) -> tuple[str, ...]:
    """The flags with the full path of every include folder that they give from `base`. Each keeps
    its form: CodeWarrior takes `-Ifolder` but not `-I`, `folder`."""
    result, is_next = [], False
    for flag in flags:
        match = None if is_next else _JOINED.fullmatch(flag) or _SPACED.fullmatch(flag)
        start = 0 if is_next else match.start(2) if match and match[2] else len(flag)
        value = flag[start:].strip(" \"'")
        is_next = bool(match) and not value
        if value and value != "-" and not value.startswith("{"):
            flag = flag[:start] + os.path.abspath(base / value)
        result.append(flag)
    return tuple(result)


def include_folders(flags: Iterable[str]) -> list[str]:
    found: list[str] = []
    change_folders(flags, lambda value: found.append(value))
    return found


def shown_folders(env: Mapping[str, str]) -> tuple[tuple[str, str], ...]:
    """The entries `real=shown` of `CL6_MAP` as (shown, real)."""
    texts = [value for name, value in env.items() if name.upper() == "CL6_MAP"]
    pairs = (entry.partition("=") for text in texts for entry in text.split("|"))
    return tuple(
        (ntpath.normpath(shown.strip()), real.strip().rstrip("\\/"))
        for real, equals, shown in pairs
        if equals and shown.strip()
    )


@dataclass(frozen=True)
class Reach:
    """What one compile can get at. `starts` are the folders that a relative path is looked for
    in, as the compiler knows them; `copies` are the snapshot's folders of headers."""

    folder: Path  # the snapshot
    copies: tuple[Path, ...]
    folders: tuple[str, ...] = ()  # of the flags and the environment
    forced: tuple[str, ...] = ()  # headers that the flags name
    shown: tuple[tuple[str, str], ...] = ()
    working_dir: Path | None = None
    temp: Path = ANY_TEMP  # where the source is

    @classmethod
    def of(cls, job, folder: Path, copies: Sequence[Path], temp: Path = ANY_TEMP) -> Reach:
        """`job` is a `HeaderCompiler` or a `CompileJob`."""
        env = {name.upper(): value for name, value in job.env.items()}
        searched = [part.strip(' "') for name in _SEARCHED for part in env.get(name, "").split(";")]
        named = [text.replace("{tmp}", str(temp)) for text in [*include_folders(job.flags), *searched]]
        home = job.working_dir or temp
        return cls(
            folder, tuple(copies), tuple(os.path.join(home, text) for text in named if text),
            tuple(m[1].strip(' "') for flag in job.flags if (m := _FORCED.fullmatch(flag))),
            shown_folders(job.env), job.working_dir, temp,
        )  # fmt: skip

    @property
    def starts(self) -> list[str]:
        return [str(self.temp), *self.folders, *map(str, self.copies)]

    def _real(self, path: str) -> Iterator[tuple[str, bool]]:
        """What the compiler opens for a path, and whether that is another one. Of the entries
        that fit, the first counts. `..` may be resolved before or after that."""
        for text in dict.fromkeys((path.replace("/", "\\"), ntpath.normpath(path))):
            for shown, real in self.shown:
                if re.match(rf"{re.escape(shown)}(?=\\|$)", text, re.IGNORECASE):
                    yield real + text[len(shown) :], True
                    break
            else:
                yield path, False

    def _is_outside(self, path: str) -> bool:
        real = os.path.realpath(path)
        return not Path(real).is_relative_to(os.path.realpath(self.folder))

    def refuse_flags(self) -> None:
        """Every include folder has to lie in the snapshot, and one that is shown under another
        path even if it is not there."""
        for value in self.folders:
            for path, is_shown in self._real(value):
                is_there = is_shown or os.path.exists(path)
                if is_there and not self._is_temp(path) and self._is_outside(path):
                    what = f"{value}, that is {path}," if is_shown else f"{value},"
                    raise EscapeError(f"the compiler would read {what} which is not in {self.folder.name}")
        for name in self.forced:
            places = [os.path.join(self.working_dir, name)] if self.working_dir else []
            places += self._places(name, 0) if is_risky(name) else []
            self._refuse(places, f"a flag names {name}")

    def _is_temp(self, path: str) -> bool:
        return Path(os.path.realpath(path)).is_relative_to(os.path.realpath(self.temp))

    def refuse_opened(self, names: Iterable[str], said: Collection[str] = ()) -> None:
        """`names` are the files that the compiler says it opened, as it knows them. Each has to
        be in the snapshot, or beside the source. `said` are names that a `#line` of the source
        gives: one of those need not be a file."""
        for name in names:
            path = os.path.join(self.working_dir or self.temp, name)
            found = [real for real, _ in self._real(path) if os.path.exists(real)]
            if not found and name not in said:
                raise EscapeError(f"the compiler opened {name}, and it can't be told what that is")
            for real in found:
                if not self._is_temp(real) and self._is_outside(real):
                    raise EscapeError(f"the compiler opened {name}, which is not in {self.folder.name}")

    def refuse_source(self, data: bytes, name: str = "the source") -> None:
        """No directive of the source may lead out of the snapshot."""
        for reading in risky_readings(data):
            self.refuse(reading, name)

    def refuse(self, reading: Reading, name: str, climbs: int = 0) -> None:
        if reading.name is None:
            raise EscapeError(f"{name} does not say what it reads: {reading.directive}")
        for text in _spellings(reading.name):
            self._refuse(self._places(text, climbs), f"{name} has {reading.directive}")

    def refuse_header(self, readings: Iterable[Reading], name: str, copy: Path) -> bool:
        """The same for a frozen header. False if there was nothing to look for elsewhere: what is
        beside the header is found first, and never changes."""
        is_loose = False
        for reading in readings:
            if not (reading.is_quoted and self._is_beside(reading.name, copy)):
                is_loose = True
                # An include is also looked for beside every header that led to this one.
                self.refuse(reading, name, (reading.name or "").count(".."))
        return is_loose

    def _is_beside(self, name: str, copy: Path) -> bool:
        root = next(root for root in self.copies if copy.is_relative_to(root))
        path = Path(os.path.normpath(copy.parent / name))
        return path.is_relative_to(root) and path.is_file()

    def _places(self, text: str, climbs: int) -> Iterator[str]:
        """Where a path may lead from each start, and from up to `climbs` folders below it."""
        for start in dict.fromkeys(filter(None, [*self.starts, str(self.working_dir or "")])):
            for depth in range(climbs + 1):
                yield os.path.join(start, *["_"] * depth, text)

    def _refuse(self, places: Iterable[str], what: str) -> None:
        for place in places:
            for path, _ in self._real(place):
                path = os.path.normpath(path)
                if os.path.exists(path) and self._is_outside(path):
                    raise EscapeError(f"{what}, which leads to {path} and not into {self.folder.name}")


def _spellings(name: str) -> set[str]:
    """The name as the bytes of a source can be read."""
    try:
        data = name.encode("latin-1")
    except UnicodeEncodeError:  # it was no text of bytes
        return {name}
    return {data.decode(code, "replace") for code in ("utf-8", "mbcs" if os.name == "nt" else "latin-1")}
