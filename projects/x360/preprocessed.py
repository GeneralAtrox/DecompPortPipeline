"""The project's part of what the Xbox 360's preprocessor wrote (`/P`), which has every macro replaced
by the compiler itself: also those of the kit, which `projects.x360.macros` does not know.

A macro of the project can also put text into a header of the kit. So each line of the kit that is
not as the kit alone has it counts as the project's.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Container, Iterator, Sequence
from dataclasses import dataclass
from functools import cached_property

from modes.mode_a.lint_text import blanked, line_of, words_of
from projects.x360.hints import HINT
from projects.x360.text import Whole
from projects.x360.used import NAME

# The compiler refuses a `#` that a macro gives, so no text of a source can look like one of these.
_MARK = re.compile(r'^#line (\d+) "((?:[^"\\\n]|\\.)*)"[ \t]*$', re.M)
_EMITTED = re.compile(r"\b__emit\s*\(\s*(0[xX][0-9A-Fa-f]+|\d+)[uUlL]*\s*\)")
_DIRECTIVE = re.compile(r"^[ \t]*#[^\n]*", re.M)
BARRIER = "__barrier_"  # what stands for an instruction that the kit has a macro for, with its number
_BARRIERS = frozenset({0x7C0004AC, 0x7C2004AC, 0x7C0006AC})  # sync, lwsync, eieio
KitLine = tuple[str, int, str]  # file, number, text


@dataclass(frozen=True)
class Chunk:
    """Text of one file. `is_kit` is whether that is one of the kit's, which has its whole path."""

    file: str
    is_kit: bool
    line: int
    text: str


def chunks_of(text: str, name_of: Callable[[str], tuple[str, bool]]) -> list[Chunk]:
    """`name_of` gives a file as (name, whether it is the kit's)."""
    marks, found, names = list(_MARK.finditer(text)), [], {}
    for mark, following in zip(marks, [*marks[1:], None]):
        if mark[2] not in names:
            names[mark[2]] = name_of(mark[2].replace("\\\\", "\\"))
        end = following.start() if following else len(text)
        found.append(Chunk(*names[mark[2]], int(mark[1]), text[mark.end() + 1 : end]))
    return found


def kit_lines(chunks: Sequence[Chunk]) -> Iterator[KitLine]:
    for chunk in chunks:
        if chunk.is_kit:
            for number, line in enumerate(chunk.text.split("\n"), chunk.line):
                if line and not line.isspace():
                    yield chunk.file, number, line.strip()


def kit_headers(chunks: Sequence[Chunk]) -> list[str]:
    """The headers of the kit that the project itself includes, in order. The first line that the
    compiler names of one need not be line 1. A file that is still open is gone on with."""
    found: list[str] = []
    around: list[Chunk] = []
    for chunk in chunks:
        files = [own.file for own in around]
        if chunk.file in files:
            del around[files.index(chunk.file) + 1 :]
            continue
        if chunk.is_kit and around and not around[-1].is_kit:
            found.append(chunk.file)
        around.append(chunk)
    return found


@dataclass(frozen=True)
class Preprocessed:
    """`whole` has the code of the source and its headers, and then the lines of the kit that the
    project has changed. An instruction that the kit has a macro for has a name in place of
    `__emit`, and a `db16cyc` is left out: `pauses` are the (file, line) of each. The first `own_parts`
    of `whole` are the project's, and each one behind them is a line of `changed`; `order` has the numbers of
    all parts as the compiler reads them. For `with_loads`, and for `whole` where the vector macros of 14.00
    are used, see `projects.x360.vectors`."""

    path: str
    whole: Whole
    pauses: tuple[tuple[str, int], ...]
    own_parts: int
    changed: tuple[KitLine, ...]
    order: tuple[int, ...]
    with_loads: Whole | None = None

    @cached_property
    def names(self) -> frozenset[str]:
        """Every name in the text."""
        return frozenset(word.text for word in words_of(self.whole.code) if NAME.fullmatch(word.text))


def _number(literal: str) -> int | None:
    """What an integer of C is, which is octal behind a zero; None for `08`, which is none."""
    try:
        return int(literal, 8 if literal[:1] == "0" and literal.isdigit() else 0)
    except ValueError:
        return None


def project_text(path: str, chunks: Sequence[Chunk], of_kit: Container[KitLine]) -> Preprocessed:
    """`path` is what the source is called in `chunks`, and `of_kit` are the lines that the kit has
    by itself."""
    own = [chunk for chunk in chunks if not chunk.is_kit]
    if not own or own[0].file != path:
        own.insert(0, Chunk(path, False, 1, ""))
    changed, order, at = [], [], len(own) - sum(not chunk.is_kit for chunk in chunks)
    for chunk in chunks:
        if chunk.is_kit:
            more = [line for line in kit_lines([chunk]) if line not in of_kit]
            order += range(len(own) + len(changed), len(own) + len(changed) + len(more))
            changed += more
        else:
            order.append(at)
            at += 1
    whole, pieces, pauses, size = Whole(), [], [], 0
    for chunk in (*own, *(Chunk(file, True, line, text + "\n") for file, line, text in changed)):
        code = _DIRECTIVE.sub(lambda found: " " * len(found[0]), blanked(chunk.text))

        def named(found: re.Match[str], chunk: Chunk = chunk, code: str = code) -> str:
            number = _number(found[1])
            if number == HINT:
                pauses.append((chunk.file, chunk.line + line_of(code, found.start()) - 1))
                return "0".ljust(len(found[0]))
            return f"{BARRIER}{number:08x}".ljust(len(found[0])) if number in _BARRIERS else found[0]

        code = _EMITTED.sub(named, code)
        lines = "\n" * (chunk.line - 1)
        whole.parts.append((size, chunk.file, lines + code, len(lines)))
        pieces.append(code)
        size += len(code)
    whole.code = "".join(pieces)
    return Preprocessed(path, whole, tuple(dict.fromkeys(pauses)), len(own), tuple(changed), tuple(order))
