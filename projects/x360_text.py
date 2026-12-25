"""A source file of an Xbox 360 project as the compiler reads it: with the project's headers in it,
and with every macro replaced.

Which arm of an `#if` counts is not known, so a macro can have several definitions. The text is then
given once for each.
"""
from __future__ import annotations

import posixpath
import re
from bisect import bisect_right
from collections import deque
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from modes.lint_text import Word, blanked, joined, line_of, views, words_of

_INCLUDE = re.compile(r"^[ \t]*#[ \t]*include\b[ \t]*(.*)$", re.M)
_QUOTED = re.compile(r"[\"<]([^\">]+)[\">]")
_DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_$][\w$]*)(.*)$", re.M)
_UNDEFINE = re.compile(r"^[ \t]*#[ \t]*undef[ \t]+([A-Za-z_$][\w$]*)", re.M)
_OTHER_LETTER = re.compile(r"\\u([0-9A-Fa-f]{4})|([^\x00-\x7f])")
_DIGRAPHS = {"%:": "# ", "<%": "{ ", "%>": " }"}
_ONCE = re.compile(r"\s*(?:#[ \t]*pragma[ \t]+once\b|#[ \t]*ifndef\b|#[ \t]*if[ \t]*!)")
_MOST_VARIANTS, _MOST_WORDS, _MOST_TEXT, _DEEPEST = 16, 2_000_000, 32_000_000, 32
_REST = "__VA_ARGS__"


class TextTooLarge(ValueError):
    """Headers or macros that grow without end."""


@dataclass(frozen=True)
class Macro:
    parameters: tuple[str, ...] | None  # None for a macro without parentheses
    body: tuple[str, ...]


Macros = Mapping[str, Sequence[Macro | None]]  # None for where it is not defined


@dataclass
class Whole:
    """The code of a source with its headers in place, without comments and what literals hold."""

    code: str = ""
    parts: list[tuple[int, str, str, int]] = field(default_factory=list)  # (start, file, its code, from where)

    def place(self, offset: int) -> tuple[str, int]:
        """The file with an offset, and the line in the source: for a header where it goes in."""
        at = bisect_right(self.parts, offset, key=lambda part: part[0]) - 1
        start, path, code, begin = self.parts[at]
        if path == self.parts[0][1]:
            return path, line_of(code, begin + offset - start)
        while self.parts[at][1] != self.parts[0][1]:
            at -= 1
        start, _, code, begin = self.parts[at]
        return path, line_of(code, begin + self.parts[at + 1][0] - start)


def with_headers(text: str, path: str, headers: Mapping[str, str]) -> Whole:
    """`headers` are by the name in `#include`. One that is not among them is the kit's."""
    known = {_plain(name): name for name in headers}
    whole, pieces, seen, size = Whole(), [], set(), 0

    def found(name: str, beside: str) -> str | None:
        folder = posixpath.dirname(beside)
        for candidate in (_plain(posixpath.join(folder, name)), _plain(name)):
            if candidate in known:
                return known[candidate]
        ending = "/" + _plain(name)
        return next((known[own] for own in sorted(known, key=len) if own.endswith(ending)), None)

    def add(own: str, code: str, begin: int, end: int) -> None:
        nonlocal size
        whole.parts.append((size, own, code, begin))
        pieces.append(code[begin:end])
        size += end - begin
        if size > _MOST_TEXT:
            raise TextTooLarge("the headers come to too much text")

    def read(own: str, content: str, around: tuple[str, ...]) -> None:
        full = _OTHER_LETTER.sub(lambda m: f"_u{(m[1] or f'{ord(m[2]):04x}').lower()}_", joined(content))
        code, at = re.sub("%:|<%|%>", lambda m: _DIGRAPHS[m[0]], blanked(full)), 0
        for line in _INCLUDE.finditer(code):
            quoted = _QUOTED.match(full, line.start(1))
            # A name that a macro gives can be that of any header.
            names = [found(quoted[1], own)] if quoted else list(headers)
            for name in names:
                if name is None or name in around or len(around) > _DEEPEST or name in seen:
                    continue
                if _ONCE.match(blanked(headers[name])):
                    seen.add(name)
                add(own, code, at, line.start())
                read(name, headers[name] + "\n", (*around, name))
                at = line.end()
        add(own, code, at, len(code))

    read(path, text, ())
    whole.code = "".join(pieces)
    return whole


def _plain(name: str) -> str:
    return posixpath.normpath(name.replace("\\", "/")).casefold()


def macros_of(code: str) -> dict[str, list[Macro | None]]:
    found: dict[str, list[Macro | None]] = {}
    for match in _DEFINE.finditer(code):
        words = [word.text for word in words_of(match[2])]
        parameters = None
        if match[2].startswith("("):
            end = words.index(")") if ")" in words else len(words)
            given = "".join(words[1:end]).replace("...", f",{_REST}").split(",")
            parameters, words = tuple(name for name in given if name), words[end + 1 :]
        body: list[str] = []
        for word in words:
            if word == "#" and body and body[-1] == "#":
                body[-1] = "##"
            else:
                body.append(word)
        macro = Macro(parameters, tuple(body))
        if macro not in found.setdefault(match[1], []):
            found[match[1]].append(macro)
    for match in _UNDEFINE.finditer(code):
        if match[1] in found and None not in found[match[1]]:
            found[match[1]].append(None)
    return found


def readings(whole: Whole, kept: re.Pattern[str]) -> Iterator[list[Word]]:
    """The words of the text for each arm of its `#if`s and each definition of its macros, and once
    as they are. What a macro gives is at the place where the macro is used. A name that `kept`
    matches stays, whatever it is defined as."""
    macros = {name: rows for name, rows in macros_of(whole.code).items() if not kept.fullmatch(name)}
    for view in views(whole.code):
        words = words_of(view)
        count = max((len(macros[name]) for name in _used(words, macros)), default=1)
        if count > _MOST_VARIANTS:
            raise TextTooLarge(f"a macro has more than {_MOST_VARIANTS} definitions")
        for variant in range(count):
            chosen = {name: rows[min(variant, len(rows) - 1)] for name, rows in macros.items()}
            yield _expanded(words, {name: macro for name, macro in chosen.items() if macro})
        if macros:
            yield words


def _used(words: Sequence[Word], macros: Macros) -> set[str]:
    found, waiting = set(), [word.text for word in words if word.text in macros]
    while waiting:
        name = waiting.pop()
        if name in macros and name not in found:
            found.add(name)
            waiting += [text for macro in macros[name] if macro for text in macro.body]
    # `##` can make the name of any other one.
    if any(macro and "##" in macro.body for name in found for macro in macros[name]):
        return set(macros)
    return found


def _expanded(words: Sequence[Word], macros: Mapping[str, Macro]) -> list[Word]:
    """As C says it: a macro is not replaced again inside its own text."""
    waiting = deque((word, frozenset()) for word in words)
    found: list[Word] = []
    steps = 0
    while waiting:
        steps += 1
        if steps > _MOST_WORDS:
            raise TextTooLarge("the macros come to too much text")
        word, hidden = waiting.popleft()
        macro = macros.get(word.text)
        if macro is None or word.text in hidden:
            found.append(word)
            continue
        body: Sequence[str] = macro.body
        given: dict[str, list[str]] = {}
        if macro.parameters is not None:
            arguments = _arguments(waiting)
            if arguments is None:
                found.append(word)
                continue
            given = _named(macro.parameters, arguments)
        inner = hidden | {word.text}
        filled = _filled(body, given, macros)
        waiting.extendleft((Word(text, word.start), inner) for text in reversed(filled))
    return found


def _arguments(waiting: deque) -> list[list[str]] | None:
    """The arguments of a call that begins in `waiting`, which are taken out of it."""
    if not waiting or waiting[0][0].text != "(":
        return None
    depth, parts = 0, [[]]
    for at, (word, _) in enumerate(waiting):
        depth += word.text == "("
        if depth == 1 and word.text == ",":
            parts.append([])
        elif depth > 1 or word.text not in "()":
            parts[-1].append(word.text)
        depth -= word.text == ")"
        if not depth:
            for _ in range(at + 1):
                waiting.popleft()
            return parts
    return None


def _named(parameters: Sequence[str], arguments: list[list[str]]) -> dict[str, list[str]]:
    """What is left over goes to the last parameter: no word may be lost."""
    given = dict(zip(parameters, arguments))
    if parameters:
        for more in arguments[len(parameters) :]:
            given[parameters[-1]] += [",", *more]
    return given | {name: [] for name in parameters[len(arguments) :]}


def _filled(body: Sequence[str], given: Mapping[str, list[str]], macros: Mapping[str, Macro]) -> list[str]:
    """The text of a macro with its arguments. Beside `##` they go in as they are."""
    found: list[str] = []
    at, is_pasted = 0, False
    while at < len(body):
        text = body[at]
        if text == "##":
            at, is_pasted = at + 1, True
            continue
        if text == "#" and at + 1 < len(body) and body[at + 1] in given:
            part, at = ['"', '"'], at + 1
        elif text not in given:
            part = [text]
        elif is_pasted or body[at + 1 : at + 2] == ("##",):
            part = list(given[text])
        else:
            part = [word.text for word in _expanded([Word(own, 0) for own in given[text]], macros)]
        if is_pasted and part and found:
            found[-1] += part.pop(0)
        found += part
        at, is_pasted = at + 1, is_pasted and not part and not found
    return [word.text for text in found for word in words_of(text)] if "##" in body else found
