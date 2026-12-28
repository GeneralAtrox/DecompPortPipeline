"""The C of a Mega Drive routine as the compiler reads it: every macro replaced by what it stands for.

The lint's rules are about what is compiled, and a macro can write any of that in pieces. So the rules
read this text. Without `#`, `##`, conditions and a second meaning of a name, what a macro gives is
little: its arguments are expanded, put into its body, and the result is read again.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, NamedTuple

from matching.m68k.header import HEADER
from modes.mode_a.lint_text import CONTROL, Finding, comments, words_of

DIRECTIVE = re.compile(r"[ \t]*#[ \t]*(\w*)")
KEYWORDS = CONTROL | frozenset(
    "auto break case char const continue default double enum extern float goto inline int long register restrict "
    "short signed static struct typedef typeof union unsigned void volatile asm".split()
)
KIT = frozenset(re.findall(r"[A-Za-z]\w+", HEADER)) - KEYWORDS - {"pragma", "once", "size", "value", "clocks", "target"}
_DECLARES = frozenset(
    "static extern typedef volatile const restrict register auto inline struct union enum void asm typeof".split()
)
_DEFINE = re.compile(r"[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(?:\(([^()]*)\))?(.*)")
_NAME = re.compile(r"[A-Za-z_]\w*")
_PAIRS = {")": "(", "]": "[", "}": "{"}
_MAY_START = frozenset("* & + - ! ~ ++ -- ( { ;".split())
_MAY_END = frozenset(") ] } ; ++ --".split())
_MOST_WORDS = 100_000


class Piece(NamedTuple):
    """A word of the text, its line, and the macros that made it, which are not used on it again."""

    text: str
    line: int
    made_by: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Macro:
    name: str
    parameters: tuple[str, ...] | None  # None where it takes no parentheses
    body: tuple[str, ...]


class _TooLong(ValueError):
    pass


def uncommented(text: str) -> str:
    """The text with a blank for each character of a comment, and its literals as they are. A directive
    goes on behind a comment of several lines, so there the ends of those lines come after it."""
    parts, last = [], 0
    for start, comment in comments(text):
        parts += [text[last:start], re.sub(r"[^\n]", " ", comment).replace("\n", "\0")]
        last = start + len(comment)
    lines = "".join([*parts, text[last:]]).split("\n")
    return "\n".join(
        line.replace("\0", " ") + "\n" * line.count("\0")
        if DIRECTIVE.match(line.replace("\0", " ")) else line.replace("\0", "\n")
        for line in lines
    )  # fmt: skip


def _macro(line: str) -> Macro | None:
    match = _DEFINE.fullmatch(line)
    if not match:
        return None
    names = None if match[2] is None else tuple(one.strip() for one in match[2].split(",")) if match[2].strip() else ()
    return Macro(match[1], names, tuple(word.text for word in words_of(match[3])))


def _faults(macro: Macro, known: Iterable[str]) -> Iterable[str]:
    """A macro stands for a value or for statements: never for half of one, or for a declaration."""
    name, body = macro.name, macro.body
    if name in KEYWORDS or name in KIT or name in known:
        yield f"{name} has a meaning already"
    names = macro.parameters or ()
    if len(set(names)) < len(names) or any(not _NAME.fullmatch(one) or one in KEYWORDS | KIT for one in names):
        yield f"the parameters of {name} are no names of their own"
    if name in body:
        yield f"{name} stands for itself"
    if "#" in body:
        yield f"{name} joins names or makes a string"
    if held := sorted(_DECLARES.intersection(body)):
        yield f"{name} hides {held[0]}"
    depth, is_list = [], False
    for word in body:
        if word in _PAIRS.values():
            depth.append(word)
        elif word in _PAIRS and (not depth or depth.pop() != _PAIRS[word]):
            yield f"{name} closes what it did not open"
            return
        is_list |= word == "," and not depth
    if depth or is_list:
        yield f"{name} holds a part of something"
    elif body and not all(
        re.match(r"[\w.'\"]", word) or word in allowed
        for word, allowed in ((body[0], _MAY_START), (body[-1], _MAY_END))
    ):
        yield f"{name} holds a part of something"


def _arguments(pending: list[Piece]) -> list[list[Piece]] | None:
    """Takes the arguments of a use off the end of `pending`, which is in reverse and ends with "("."""
    depth, parts = 0, [[]]
    for back in range(len(pending) - 1, -1, -1):
        text = pending[back].text
        depth += (text in "([{") - (text in ")]}")
        if not depth:
            del pending[back:]
            return parts
        if text == "," and depth == 1:
            parts.append([])
        elif back < len(pending) - 1:
            parts[-1].append(pending[back])
    return None


def _expand(pieces: list[Piece], macros: dict[str, Macro]) -> list[Piece]:
    """A name that stays, since its use is not whole or it made itself, is a fault that `expanded` tells."""
    pending, done, steps = pieces[::-1], [], 0
    while pending:
        steps += 1
        if steps + len(pending) > _MOST_WORDS:
            raise _TooLong
        piece = pending.pop()
        macro = macros.get(piece.text)
        if macro is None or piece.text in piece.made_by:
            done.append(piece)
            continue
        values: dict[str, list[Piece]] = {}
        if macro.parameters is not None:
            parts = _arguments(pending) if pending and pending[-1].text == "(" else None
            if parts is None or len(parts) != max(len(macro.parameters), 1) or not macro.parameters and parts[0]:
                done.append(piece)
                continue
            values = {name: _expand(part, macros) for name, part in zip(macro.parameters, parts)}
        made = []
        for word in macro.body:
            made += values[word] if word in values else [Piece(word, piece.line)]
        made_by = piece.made_by | {macro.name}
        pending += [Piece(one.text, piece.line, one.made_by | made_by) for one in reversed(made)]
    return done


def _text(pieces: list[Piece]) -> str:
    """One text again, with each word on the line where it is written."""
    parts, line = [], 1
    for piece in pieces:
        if piece.line > line:
            parts.append("\n" * (piece.line - line))
            line = piece.line
        parts.append(piece.text)
        parts.append(" ")
    return "".join(parts)


def expanded(code: str) -> tuple[str, list[Finding]]:
    """The code without directives and macros, and what is wrong with the macros. `code` has neither
    joined lines nor comments, and its literals are empty."""
    macros: dict[str, Macro] = {}
    findings, done, pending = [], [], []
    depth = 0

    def flush() -> None:
        done.extend(_expand(pending, macros))
        pending.clear()

    try:
        for number, line in enumerate(code.split("\n"), 1):
            if not (directive := DIRECTIVE.match(line)):
                words = words_of(line)
                depth += sum((word.text in "([") - (word.text in ")]") for word in words)
                pending += [Piece(word.text, number) for word in words]
                continue
            if depth or pending and pending[-1].text not in (";", "}", "{"):
                findings.append(Finding("m68k-directive", number, "a directive in the middle of something"))
            flush()
            if directive[1] == "include":
                if macros or done:
                    findings.append(Finding("m68k-directive", number, "an #include behind other text"))
            elif directive[1] != "define":
                findings.append(Finding("m68k-directive", number, f"no directive for a routine: {line.strip()}"))
            else:
                if macro := _macro(line):
                    findings += [Finding("m68k-macro", number, text) for text in _faults(macro, macros)]
                    macros[macro.name] = macro
                else:
                    findings.append(Finding("m68k-macro", number, f"unreadable: {line.strip()}"))
        flush()
        findings += [Finding("m68k-macro", one.line, f"{one.text} is not used as it is defined")
                     for one in done if one.text in macros]  # fmt: skip
    except (_TooLong, RecursionError):
        findings.append(Finding("m68k-macro", 1, "macros that never end"))
        return code, findings
    return _text(done), findings
