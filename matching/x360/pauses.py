"""Whether each `db16cyc` that a source emits is one of the original's, in the function that has it.

The lint only sees how the statement is written. Which function gets it is known once the source is
compiled: the one around it, or each one that it is expanded into. Every one of these has to have the
instruction in the original, whichever function of the source is judged. One that no code is made of
has no place in a source: nothing can show that it is right.
"""
from __future__ import annotations

import struct
from collections.abc import Collection, Mapping, Sequence, Set

from formats.coff_debug import LineRow, function_rows
from formats.object_unit import ObjectUnit
from matching.multi_ver import CompileError
from matching.x360.binding import Problem
from matching.x360.remade import Remade, reached
from matching.x360.unit import CompiledCode, ObjectCode
from projects.x360.hints import HINT, hint_lines
from projects.x360.lint import RAW_BYTES

Place = tuple[str, int]  # file and line


def _emitting(unit: ObjectUnit) -> dict[str, list[LineRow]]:
    """The lines of each function that a `db16cyc` is made of."""
    code, found = ObjectCode(unit), {}
    for name, rows in function_rows(unit).items():
        if name not in code.functions:
            continue
        own = code.function(name)
        words = struct.unpack_from(f">{len(own.code) // 4}I", own.code)
        at = [4 * index - own.entry for index, word in enumerate(words) if word == HINT]
        if made := [row for row in rows if any(row.start <= one and (row.end is None or one < row.end) for one in at)]:
            found[name] = made
    return found


def _is_of(row: LineRow, place: Place) -> bool:
    file = place[0].replace("/", "\\").casefold()
    return row.line == place[1] and (row.file == file or row.file.endswith("\\" + file))


def _written(sources: Sequence[tuple[str, str]], headers: Mapping[str, str], read: Sequence[Collection[str]]) -> list[set[Place]]:
    """Where each unit has the statement, also where the preprocessor leaves it out."""
    found = []
    for (path, text), own in zip(sources, read):
        files = {path: text, **{name: headers[name] for name in own if name in headers}}
        found.append({(file, line) for file, content in files.items() for line in hint_lines(content)})
    return found


def pause_problems(
    sources: Sequence[tuple[str, str]], headers: Mapping[str, str], read: Sequence[Collection[str]],
    words: Mapping[str, Sequence[int]], remade: Remade, code: CompiledCode,
) -> list[Problem]:  # fmt: skip
    """`sources` are (name that the compiler has for it, text) of each unit, `read` the headers that
    each has read, `words` those of the original for each function that was compared with it, and `code`
    what was compared."""
    written, live = _written(sources, headers, read), [set(text.pauses) for text in remade.texts]
    if not any(written) and not any(live):
        return []
    having = {name for name, own in words.items() if HINT in own}
    found: dict[str, int] = {}

    def refuse(place: Place, why: str) -> None:
        found[f"{place[0]}:{place[1]}: {why}"] = place[1]

    for own, there in zip(written, live):
        for place in sorted(own | there):
            if place not in there:
                refuse(place, "this db16cyc is in text that the preprocessor leaves out")
            elif not having:
                refuse(place, "no function of the original has a db16cyc")
    if found:
        return [Problem(RAW_BYTES, line, why) for why, line in found.items()]
    try:
        helpers: set[str] = set()
        for unit, there in zip(remade.unexpanded, live):
            emitting = _emitting(unit)
            for place in sorted(there):
                owners = {name for name, rows in emitting.items() if any(_is_of(row, place) for row in rows)}
                if not owners:
                    refuse(place, "no code is made of this db16cyc")
                for name in sorted(owners & words.keys() - having):
                    refuse(place, f"the original of {name} has no db16cyc")
                helpers |= owners - words.keys()
        for name, called in _calling(helpers, words.keys(), having, remade, code):
            found[f"{name} calls {called}, which has a db16cyc, and its original does not"] = 0
    except CompileError as error:
        found[f"cannot tell which functions have a db16cyc: {error}"] = 0
    return [Problem(RAW_BYTES, line, why) for why, line in found.items()]


def _calling(
    helpers: Set[str], judged: Set[str], having: Set[str], remade: Remade, code: CompiledCode
) -> list[tuple[str, str]]:
    """The judged functions that have none and name one that does, also in code that can never run.

    One of `helpers` has no place of its own in the original, so it can only be a part of its callers.
    One that has a place may be called, but then the code that was judged has to show the call. What
    any other judged function is made of is its own affair, so nothing is followed through one.
    """
    found = []
    for name in sorted(judged - having) if helpers or having else ():
        stops = judged - {name} - having
        others = remade.named_by({name}, stops, having) & (helpers | having)
        shown = reached(code, {name} & code.functions.keys(), stops, having) & having if others else set()
        found += [(name, other) for other in sorted(others - shown)]
    return found
