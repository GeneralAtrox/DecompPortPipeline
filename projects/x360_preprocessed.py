"""The project's part of what the Xbox 360's preprocessor wrote (`/P`), which has every macro replaced
by the compiler itself: also those of the kit, which `projects.x360_macros` does not know.

A macro of the project can also put text into a header of the kit. So each line of the kit that is
not as the kit alone has it counts as the project's.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Container, Iterator, Sequence
from dataclasses import dataclass, field
from functools import cached_property

from core.worker_policy import expanded_refusal
from modes.lint_text import Finding, blanked, line_of, words_of
from projects.x360_hints import HINT
from projects.x360_text import Whole
from projects.x360_used import NAME

# The compiler refuses a `#` that a macro gives, so no text of a source can look like one of these.
_MARK = re.compile(r'^#line (\d+) "((?:[^"\\\n]|\\.)*)"[ \t]*$', re.M)
_EMITTED = re.compile(r"\b__emit\s*\(\s*(0[xX][0-9A-Fa-f]+|\d+)[uUlL]*\s*\)")
BY_NUMBER = re.compile(r"\b(?:__?emit(?:__)?|_?_?asm(?:__)?)\b")
_DIRECTED = re.compile(r"pragma|declspec|attribute|\$", re.I)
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
    """The headers of the kit that the project itself includes, in order."""
    pairs = zip(chunks, chunks[1:])
    return [after.file for before, after in pairs if after.is_kit and not before.is_kit and after.line == 1]


@dataclass(frozen=True)
class Preprocessed:
    """`whole` has the code of the source and its headers, and then the lines of the kit that the
    project has changed. An instruction that the kit has a macro for has a name in place of
    `__emit`, and a `db16cyc` is left out: `pauses` are the (file, line) of each."""

    path: str
    whole: Whole
    pauses: tuple[tuple[str, int], ...]
    findings: tuple[Finding, ...] = field(default=())

    @cached_property
    def names(self) -> frozenset[str]:
        """Every name in the text."""
        return frozenset(word.text for word in words_of(self.whole.code) if NAME.fullmatch(word.text))


def project_text(path: str, chunks: Sequence[Chunk], of_kit: Container[KitLine]) -> Preprocessed:
    """`path` is what the source is called in `chunks`, and `of_kit` are the lines that the kit has
    by itself."""
    own = [chunk for chunk in chunks if not chunk.is_kit]
    if not own or own[0].file != path:
        own.insert(0, Chunk(path, False, 1, ""))
    changed = [Chunk(file, True, line, text + "\n") for file, line, text in kit_lines(chunks) if (file, line, text) not in of_kit]
    whole, pieces, pauses, findings, size = Whole(), [], [], [], 0
    for chunk in (*own, *changed):
        code = _DIRECTIVE.sub(lambda found: " " * len(found[0]), blanked(chunk.text))

        def named(found: re.Match[str], chunk: Chunk = chunk, code: str = code) -> str:
            number = int(found[1], 0)
            if number == HINT:
                pauses.append((chunk.file, chunk.line + line_of(code, found.start()) - 1))
                return "0".ljust(len(found[0]))
            return f"{BARRIER}{number:08x}".ljust(len(found[0])) if number in _BARRIERS else found[0]

        code = _EMITTED.sub(named, code)
        findings += _refused(chunk, code)
        lines = "\n" * (chunk.line - 1)
        whole.parts.append((size, chunk.file, lines + code, len(lines)))
        pieces.append(code)
        size += len(code)
    whole.code = "".join(pieces)
    return Preprocessed(path, whole, tuple(dict.fromkeys(pauses)), tuple(findings))


def _refused(chunk: Chunk, code: str) -> Iterator[Finding]:
    """What no source may have, whichever function has it, and here only once the macros are
    replaced."""

    def said(rule: str, what: str, offset: int) -> Finding:
        number = chunk.line + line_of(code, offset) - 1
        return Finding(rule, number, f"{chunk.file}:{number}: a macro gives {what}")

    by_number = list(BY_NUMBER.finditer(code))
    for found in by_number:
        yield said("assembler" if "asm" in found[0] else "raw-bytes", found[0], found.start())
    if (found := _DIRECTED.search(code)) and not by_number and (why := expanded_refusal(code.encode("latin-1", "replace"))):
        yield said("policy", why, found.start())
