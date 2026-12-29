"""Clean-room guard: refuse project inputs that reach a repository kept as test truth only.

A repository is recognised by its CLEANROOM.md, or by name, because that marker is untracked and so
missing from a fresh clone. Errors other than "not there" propagate, so a folder that cannot be
read is refused rather than allowed.
"""
from __future__ import annotations

import os
import re
from collections import deque
from pathlib import Path
from typing import Iterable, Iterator

MARKER = "CLEANROOM.md"
FORBIDDEN_REPOS = frozenset({
    "ac-decomp", "melee", "pikmin", "pikmin2", "pso-decomp", "tp",
    "halo2-decompiled", "nfsu2-gba", "rb3-xenon", "white-knight-chronicles-2-jp-byte-match",
    "tlg", "xc2-decomp", "so3-decomp", "lom-decomp", "radiant-dawn-decomp", "smt4-decomp",
    "dc-decomp-kickoff",
    "bw2modtools", "gtasa-windows-matching", "sa_modern", "black-and-white-decomp-verified",
    "info_fields.tsv",
})
REMOTE_HOSTS = frozenset({"laptop2", "magnus"})
MAX_SCANNED_FOLDERS = 20_000

_PREFIX = re.compile(r"([A-Za-z0-9_+.-]{2,}):")  # two or more characters: not a drive letter
_CLONE_SUFFIX = re.compile(r"(\.git|\.zip|\.7z|\.rar|\.tar(?:\.gz)?|-main|-master)$")

# Options whose value is a path the compiler reads. Too wide a match only checks a path that does
# not exist, so nothing here needs to know which compiler the flags are for.
_SPACED_OPTIONS = (
    "-isystem -iquote -idirafter -iframework -isysroot -iprefix -iwithprefixbefore -iwithprefix "
    "-include-pch -include -imacros -imultilib -ir -i -prefix -precompile -gccinc -specs "
    "--sysroot --preinclude --include-directory --include -B -L -F -T -J -I "
    "/external:I -external:I /imsvc -imsvc /winsysroot -winsysroot /FI -FI /FU -FU /AI -AI "
    "/Fp -Fp /Fd -Fd /Yc -Yc /Yu -Yu /Tp -Tp /Tc -Tc /I /i"
)
_PATH_OPTION = re.compile(
    "(?:(?i:[-/]libpath:)|"
    + "|".join(map(re.escape, sorted(_SPACED_OPTIONS.split(), key=len, reverse=True)))
    + r")[\s=:]*"
)
_JOINED_ONLY = re.compile(r"[-/](?:Y[cu]|F[pd]|J)")  # alone, these take no value
_DEFINE = re.compile(r"[-/][DU]\s*")
_PASS_THROUGH = re.compile(
    r"-W[lpa],|-X(?:linker|clang|preprocessor|assembler)[\s=]*"
    r"|[-/]clang:|[-/]Q(?:option|location),[^,]*,"  # clang-cl; Intel C++, after the tool's name
)
_ERROR_INVALID_NAME = 123  # Windows: no file can have this name


class CleanRoomViolation(PermissionError):
    """An input lies inside, or contains, a repository marked as test truth only."""


def is_remote(text: str) -> bool:
    """True for `<host>:<path>` on a known host; URL schemes and drive letters are not remote."""
    prefix = _PREFIX.match(text)
    return bool(prefix) and prefix[1].casefold() in REMOTE_HOSTS


def refuse_forbidden_names(path: str | os.PathLike[str]) -> None:
    """Raise if any component of a local or remote path is a clean-room repository's name."""
    for part in re.split(r"[\\/:]+", os.fspath(path)):
        name = part.strip(" .").casefold()  # Windows ignores trailing dots and spaces
        if _CLONE_SUFFIX.sub("", name) in FORBIDDEN_REPOS:
            raise CleanRoomViolation(f"{path} names clean-room repository {part!r}")


def assert_clean_room_path(path: str | os.PathLike[str]) -> Path:
    """Return the absolute path, or raise if it is a clean-room repository or inside one.

    The path is checked both as written and with links resolved.
    """
    absolute = Path(os.path.abspath(path))
    for start in {absolute, Path(os.path.realpath(path))}:
        refuse_forbidden_names(start)
        for folder in (start, *start.parents):
            try:
                os.lstat(folder / MARKER)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as error:
                # A flag's value that is no path, such as `warning(disable:4786)`.
                if getattr(error, "winerror", None) == _ERROR_INVALID_NAME:
                    continue
                raise
            raise CleanRoomViolation(f"{path} is inside clean-room repository {folder}")
    return absolute


def assert_clean_room_input(base: Path, text: str) -> Path:
    """Check one local input named by a project in folder `base`, including everything below it."""
    if _PREFIX.match(text):
        raise CleanRoomViolation(f"{text!r} names a host or URL scheme where a local path belongs")
    path = assert_clean_room_path(base / text)
    if os.path.isdir(path):
        _scan_below(path)
    return path


def _scan_below(root: Path) -> None:
    """Breadth first, so a folder of repositories is refused after reading one level."""
    pending = deque([os.fspath(root)])
    followed = set()
    scanned = 0
    while pending:
        folder = pending.popleft()
        scanned += 1
        if scanned > MAX_SCANNED_FOLDERS:
            raise CleanRoomViolation(
                f"{root} holds over {MAX_SCANNED_FOLDERS} folders, too many to check; "
                "name a narrower folder"
            )
        with os.scandir(folder) as entries:
            for entry in entries:
                if entry.name.casefold() == MARKER.casefold():
                    raise CleanRoomViolation(f"{root} contains clean-room repository {folder}")
                linked = entry.is_symlink() or entry.is_junction()
                if linked:
                    assert_clean_room_path(entry.path)
                refuse_forbidden_names(entry.path)
                if not entry.is_dir():
                    continue
                target = os.path.realpath(entry.path) if linked else entry.path
                if target not in followed:
                    pending.append(target)
                if linked:
                    followed.add(target)


def flag_paths(flags: Iterable[str]) -> Iterator[str]:
    """Every path that compiler flags may read from, written `-Ipath`, `-I path` or `-I`, `path`."""
    value_expected = False
    for flag in flags:
        text = re.sub(r"""\\?["']""", "", flag).strip()
        if value_expected:
            value_expected = False
            yield text
            if not text.startswith(("-", "/")):
                continue
        for piece in re.split(r"\s+(?=[-/@])", text):
            value_expected = yield from _piece_paths(piece)


def _piece_paths(piece: str) -> Iterator[str]:
    """Yield the paths in one option; returns True when its value is the next flag."""
    if piece.startswith("@"):
        raise CleanRoomViolation(f"response file {piece} hides its flags; list them directly")
    if wrapper := _PASS_THROUGH.match(piece):
        yield from flag_paths(piece[wrapper.end() :].split(","))
        return False
    if define := _DEFINE.match(piece):
        yield from _define_paths(piece[define.end() :])
        return False
    if not piece.startswith(("-", "/")):
        if piece:
            yield piece
            yield from _define_paths(piece)  # the value of a separate `-D`
        return False
    if re.fullmatch(r"/[^:=]*[\\/][^:=]*", piece):  # `/usr/include`, or a harmless misreading
        yield piece
    if option := _PATH_OPTION.match(piece):
        value = piece[option.end() :]
        yield from filter(None, value.split(";"))
        return not value and not _JOINED_ONLY.match(piece)
    yield from filter(None, re.split("[=:]", piece, maxsplit=1)[1:])
    return False


def _define_paths(define: str) -> Iterator[str]:
    """The path in `HEADER="some/file.h"`, which source can name with `#include HEADER`."""
    value = define.partition("=")[2].strip("<>")
    if re.search(r"[\\/]", value) and not _PREFIX.match(value):
        yield value
