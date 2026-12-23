"""Keep a frozen compile inside its snapshot: which folders and files it may read headers from.

A folder that only exists on another machine, as in paths that a compiler maps by itself, is no
way out: nothing can be read there.
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

_JOINED = re.compile(r"([-/]I|[-/]external:I|[-/]imsvc|-isystem|-iquote|-idirafter)[ =]*(.*)", re.DOTALL)
_SPACED = re.compile(r"(-ir?)(?: +(.*))?", re.DOTALL)  # CodeWarrior's; `-inline` is something else
_DIRECTIVE = re.compile(rb"^[ \t]*#[ \t]*include[ \t]*[\"<]([^\">\r\n]+)[\">]", re.MULTILINE)
_FORCED = re.compile(r"[-/](?:FI|Yu)(.+)", re.DOTALL)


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


def include_folders(flags: Iterable[str]) -> list[str]:
    found: list[str] = []
    change_folders(flags, lambda value: found.append(value))
    return found


def _is_outside(path: Path, folder: Path) -> bool:
    path = Path(os.path.realpath(path))
    return path.exists() and not path.is_relative_to(os.path.realpath(folder))


def refuse_outside_flags(
    flags: Sequence[str], env: Iterable[tuple[str, str]], working_dir: Path | None, folder: Path
) -> None:
    """Every include folder has to lie in the snapshot `folder`."""
    forced = [match[1] for flag in flags if (match := _FORCED.fullmatch(flag))]
    searched = [part for name, value in env if name.upper() == "INCLUDE" for part in value.split(";")]
    for value in filter(None, [*include_folders(flags), *searched, *forced]):
        if "{" in value:  # the temp folder of the compile
            continue
        path = Path(working_dir, value) if working_dir else Path(value)
        if path.is_absolute() and _is_outside(path, folder):
            raise EscapeError(f"the compiler would read {value}, which is not in {folder.name}")


def refuse_outside_includes(
    data: bytes, name: str, near: Sequence[Path], folder: Path
) -> None:
    """No `#include` of a text may lead out of the snapshot, by a full path or by `..`. `near` are
    the folders that a relative one can start from."""
    for match in _DIRECTIVE.finditer(data):
        text = match[1].decode("utf-8", "replace").strip()
        if not (is_full := bool(re.match(r"[A-Za-z]:|[\\/]", text))) and ".." not in text:
            continue
        for path in [Path(text)] if is_full else [Path(place, text) for place in near]:
            if _is_outside(path, folder):
                raise EscapeError(f"{name} includes {text}, which is not in {folder.name}")
