"""The expanded text of a whole unit, read so that every literal and every value in it still counts.

`definition_scan` reads a text whose literals are empty, as a brace in a string would mislead it. Two
helpers that differ in such a literal alone would then be the same, so here each is kept in `shifted`
characters, which no pattern for code matches, until `blanked` takes them out.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import NamedTuple

from core.c_phases import code_readings, shifted
from core.definition_scan import _read, _scope_of, HEADER, OWN

_SHIFTED = re.compile("[\ue000-\ue0ff]+")
_VALUES = re.compile(r"=\s*(\{)")
# `(*done)(int)`, a parameter that points to a function. Its name is that of no function.
_POINTER = re.compile(r"(\(\s*(?:\w+\s+|\w+\s*::\s*)*[*&]\s*(?:const\b\s*)?)(\w+)(\s*\)\s*\()")
_STOP = re.compile(f"[;{{}}{HEADER}]")
_BRACE = re.compile(r"[{}]")
_NOT_PUBLIC = re.compile(r"\b(?:static|constexpr|_*(?:force)?inline_*)\b")
_IN_CLASS = re.compile(r"\b(?:class|struct|union)\b")
# Blanks between a word and a sign mean nothing. Those before a literal are left, as in `L "a"`.
_IDLE = re.compile(r"(?<=\w) (?=[^\w\s\"])|(?<=[^\w\s\"]) (?=\w)")


def blanked(code: str) -> str:
    """The text with every literal empty, as `definition_scan` reads it."""
    return _SHIFTED.sub("", code)


def readable(code: str) -> str:
    """The text as a source writes it."""
    literal = lambda match: "".join(chr(ord(one) - 0xE000) for one in match[1])  # noqa: E731
    return re.sub("\"?([\ue000-\ue0ff]+)\"?", literal, code)


def words(text: str) -> str:
    """The text without the blanks and marks that mean nothing."""
    return _IDLE.sub("", " ".join(text.translate({1: " ", 2: " "}).split()))


def _plain_heads(code: str) -> str:
    """The text without what only looks like a function's head: `T(1), {` among the values of an
    array, and the names of parameters that point to functions. The marks in it stay, and what is
    taken out is `shifted`."""
    kept, at = [], 0
    while found := _VALUES.search(code, at):
        depth, end = 0, found.start(1)
        for end in range(found.start(1), len(code)):
            depth += (code[end] == "{") - (code[end] == "}")
            if not depth or code[end] == ";":  # with a `;` these are no values
                break
        is_whole = not depth and code[end] == "}"
        text = code[found.start(1) : end + 1]
        values = "".join(re.findall(f"[{OWN}{HEADER}]", text)) + shifted(words(text))
        kept += [code[at : found.start(1)], f"0{values}" if is_whole else "{"]
        at = end + 1 if is_whole else found.end()
    return _POINTER.sub(lambda m: f"{m[1]}{shifted(m[2])}{m[3]}", "".join(kept) + code[at:])


def marked(parts: Iterable[tuple[bool, bytes]]) -> list[str]:
    """The readings of the text, with a mark before each part that says whose it is."""
    whole = b"\n".join((OWN if own else HEADER).encode() + b"\n" + text for own, text in parts)
    return [_plain_heads(code) for code in code_readings(whole, keeps_literals=True)]


class Body(NamedTuple):
    """The text of a function with its head, and the heads of the scopes that it is in."""

    scopes: str
    text: str

    @property
    def is_hidden(self) -> bool:
        """Whether its head keeps it from being a function that every file can call."""
        head = self.text.partition("{")[0]
        return bool(_NOT_PUBLIC.search(head) or _IN_CLASS.search(self.scopes))


def bodies(code: str, *, has_statements: bool = False) -> Iterator[tuple[Body, int, int]]:
    """Every function that begins in the source's own text, and where. What this can't tell is left
    out, and then counts as new. `has_statements` gives the statements between them as well."""
    scopes: list[str] = []
    at = start = max(code.find(OWN), 0)
    while stop := _STOP.search(code, at):
        at = stop.end()
        if stop[0] == HEADER:
            at = code.find(OWN, at)
            if at < 0:
                return
        elif stop[0] == "}":
            del scopes[-1:]
        elif stop[0] == "{":
            head = code[start : stop.start()]
            tokens, is_template = _read(blanked(head))
            if _scope_of(tokens, is_template):
                scopes.append(words(head))
            else:
                depth = 1
                while depth and (brace := _BRACE.search(code, at)):
                    depth, at = depth + (1 if brace[0] == "{" else -1), brace.end()
                if depth:
                    return
                if tokens:
                    yield Body(" { ".join(scopes), words(code[start:at])), start, at
        elif has_statements:
            yield Body(" { ".join(scopes), words(code[start:at])), start, at
        start = at
