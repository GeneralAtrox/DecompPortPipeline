"""Judge one C or C++ source against a function of a PlayStation 2 program: lint, compile, compare."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from compilers.ps2.drivers import compile_source
from core.cleanroom import assert_clean_room_path
from formats.object_unit import ObjectUnit
from formats.ps2 import Ps2Program, symbol_image
from matching.ps2.verify import REFUSED, Problem, Verdict, known_names, verify_function
from modes.mode_a.lint import lint_source
from symbols.ps2.functions import list_functions

LINT = "lint"
_HEADERS = (".h", ".hpp", ".inl", ".hxx")


def program_names(path: str | os.PathLike[str]) -> dict[str, frozenset[int]]:
    """The addresses of the names of a program with symbols; nothing for a stripped one."""
    return known_names(symbol_image(path).symbols)


def names_at(given: Iterable[str]) -> dict[str, frozenset[int]]:
    found: dict[str, frozenset[int]] = {}
    for text in given:
        name, _, place = text.rpartition("=")
        if not name or name in found:
            raise ValueError(f"--at {text!r}: say NAME=ADDRESS, once for each name")
        found[name] = frozenset((int(place, 16),))
    return found


def listed_size(program: Ps2Program, va: int, part: str = "") -> int:
    """The size that the list of functions gives, if its bounds are sure."""
    place = program.at(va, part).name
    for function in list_functions(program):
        if (function.part, function.start) == (place, va):
            if function.sure:
                return function.size
            raise ValueError(f"the bounds of {va:#x} are not sure ({'; '.join(function.doubts)}): give --size")
    raise ValueError(f"no function is known to start at {va:#x} in {place}: give --size")


def lint_problems(source: str, name: str, headers: Mapping[str, str]) -> list[Problem]:
    """What no source may have, such as assembler. It is looked for in the headers too."""
    texts = {name: source, **headers}
    return [
        Problem(LINT, found.line, f"{path}:{found.line}: {found.rule}: {found.text}")
        for path, text in texts.items()
        for found in lint_source(text, path, beside=[other for own, other in texts.items() if own != path]).bans
    ]


def _headers(folders: Iterable[str | os.PathLike[str]]) -> dict[str, str]:
    found: dict[str, str] = {}
    for folder in folders:
        root = assert_clean_room_path(folder)
        for path in sorted(root.rglob("*")):
            if path.suffix.lower() in _HEADERS and path.is_file():
                found.setdefault(path.relative_to(root).as_posix(), path.read_bytes().decode("utf-8", "replace"))
    return found


def only_function(unit: ObjectUnit, name: str) -> str:
    names = [symbol.name for symbol in unit.symbols if symbol.is_function and symbol.section_index is not None]
    if name in names:
        return name
    if name or len(names) != 1:
        raise ValueError(f"say with --name which function is meant: {', '.join(names) or 'the source has none'}")
    return names[0]


def check_source(
    program: Ps2Program, part: str, va: int, size: int, source: Path, compiler: str, flags: Sequence[str],
    include: Sequence[str] = (), known: Mapping[str, frozenset[int]] | None = None, name: str = "",
) -> Verdict:  # fmt: skip
    path = assert_clean_room_path(source)
    data = path.read_bytes()
    if problems := lint_problems(data.decode("utf-8", "replace"), path.name, _headers(include)):
        return Verdict(REFUSED, name or path.name, program.at(va, part).name, va, size, tuple(problems))
    unit = compile_source(compiler, data, path.name, flags, include)
    return verify_function(unit, only_function(unit, name), program, va, size, known, part)
