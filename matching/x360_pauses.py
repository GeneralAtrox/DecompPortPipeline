"""Whether each `db16cyc` that a source emits is one of the original's, in the function that has it.

The lint only sees how the statement is written. Which function gets it is known once the source is
compiled: the one around it, or each one that it is expanded into. Every one of these has to have the
instruction in the original, whichever function of the source is judged.
"""
from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence

from formats.coff_debug import function_lines
from formats.object_unit import ObjectUnit
from matching.x360_binding import Problem
from matching.x360_remade import Remade
from matching.x360_unit import CompiledCode
from projects.x360_hints import HINT, hint_lines
from projects.x360_lint import RAW_BYTES


def _has_hint(code: CompiledCode, name: str) -> bool:
    data = code.function(name).code
    return HINT in struct.unpack_from(f">{len(data) // 4}I", data)


def _owners(unit: ObjectUnit, file: str, lines: Sequence[int]) -> list[str]:
    """The function around each line of a file; "" where no function was made of it."""
    ranges = [
        (first, last, name)
        for name, (own, first, last) in function_lines(unit).items()
        if own.endswith("\\" + file.replace("/", "\\").casefold())
    ]
    return [max((row for row in ranges if row[0] <= line <= row[1]), default=(0, 0, ""))[2] for line in lines]


def pause_problems(
    code: CompiledCode, units: Sequence[ObjectUnit], texts: Sequence[tuple[str, str]], headers: Mapping[str, str],
    words: Mapping[str, Sequence[int]], expanded: Sequence[str], remade: Remade,
) -> list[Problem]:  # fmt: skip
    """`texts` are (name that the compiler has for it, text) of each unit, and `words` those of the
    original for each function that was compared with it."""
    if not any(map(hint_lines, (*(text for _, text in texts), *headers.values()))):
        return []
    having = {name for name, own in words.items() if HINT in own}
    # A function that was not found in the original is refused for that, unless none there can be it.
    doubtful = (words.keys() if having else code.functions.keys()) - having
    found = {
        f"{name} has a db16cyc, and the original has none there": 0
        for name in sorted(doubtful & code.functions.keys()) if _has_hint(code, name)
    }  # fmt: skip
    for unit, (path, text) in zip(units, texts):
        for file, own in ((path, text), *headers.items()):
            lines = hint_lines(own)
            for line, name in zip(lines, _owners(unit, file, lines)):
                if name in words.keys() - having:
                    found[f"{file}:{line}: the original of {name} has no db16cyc"] = line
                elif not name and file == path and not having:
                    found[f"{file}:{line}: no function of the original has a db16cyc"] = line
    # What was expanded is part of each function that it is called from where nothing is.
    if any(name in code.functions and _has_hint(code, name) for name in expanded):
        for name in sorted(words.keys() - having):
            parts = remade.used_by({name}, words.keys() - {name}) - {name}
            if any(part in code.functions and _has_hint(code, part) for part in parts):
                found[f"{name} calls what has a db16cyc, and its original has none"] = 0
    return [Problem(RAW_BYTES, line, why) for why, line in found.items()]

