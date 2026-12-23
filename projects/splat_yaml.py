"""The part of YAML that splat's files use, since no YAML package is among the requirements.

Maps and lists by indentation, `[...]` and `{...}` on one line, `|` blocks and plain or quoted
scalars. Anything else, such as anchors, is an error and never guessed at.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from projects.base import AdapterError

type Yaml = str | int | bool | None | list[Yaml] | dict[str, Yaml]

_KEY = re.compile(r"""("[^"]*"|'[^']*'|[^\s\[\]{}#&*!|>'"%@`,][^:#]*?)\s*:(?:\s+|$)""")
_INT = re.compile(r"[-+]?(?:0x[0-9A-Fa-f]+|0|[1-9][0-9]*)")
_WORDS = {"yes": True, "true": True, "on": True, "no": False, "false": False, "off": False}
_NOTHING = ("", "~", "null")


@dataclass(frozen=True)
class _Line:
    number: int
    indent: int
    text: str


def _without_comment(text: str) -> str:
    quote = ""
    for at, char in enumerate(text):
        if quote:
            quote = "" if char == quote else quote
        elif char in "\"'" and (at == 0 or text[at - 1] in " [{,:"):
            quote = char
        elif char == "#" and (at == 0 or text[at - 1].isspace()):
            return text[:at].rstrip()
    return text.rstrip()


def scalar(text: str) -> Yaml:
    if text[:1] in ('"', "'"):
        if len(text) < 2 or text[-1] != text[0]:
            raise AdapterError(f"an open quote: {text[:40]}")
        return text[1:-1]
    if text in _NOTHING:
        return None
    if text[0] in "&*!>%@`":
        raise AdapterError(f"YAML that is not read here: {text[:40]}")
    if _INT.fullmatch(text):
        return int(text, 0)
    return _WORDS.get(text.lower(), text)


class _Flow:
    """`[a, {b: c}]`"""

    def __init__(self, text: str) -> None:
        self.text, self.at = text, 0

    def _peek(self) -> str:
        while self.text[self.at : self.at + 1].isspace():
            self.at += 1
        return self.text[self.at : self.at + 1]

    def _word(self, stops: str) -> str:
        start = self.at
        if self._peek() in ('"', "'") and self._peek():
            self.at = self.text.find(self.text[self.at], self.at + 1) + 1
            if not self.at:
                raise AdapterError(f"an open quote: {self.text[:40]}")
        while self.at < len(self.text) and self.text[self.at] not in stops:
            self.at += 1
        return self.text[start : self.at].strip()

    def value(self) -> Yaml:
        opener = self._peek()
        if opener not in ("[", "{"):
            return scalar(self._word(",]}"))
        self.at += 1
        closer, items, pairs = "]" if opener == "[" else "}", [], {}
        while self._peek() != closer:
            if not self._peek():
                raise AdapterError(f"an open bracket: {self.text[:40]}")
            if opener == "[":
                items.append(self.value())
            else:
                key = str(scalar(self._word(":,}")))
                if self._peek() == ":":
                    self.at += 1
                    pairs[key] = self.value()
                elif self._peek() in (",", "}"):
                    pairs[key] = None
                else:
                    raise AdapterError(f"an open bracket: {self.text[:40]}")
            if self._peek() == ",":
                self.at += 1
        self.at += 1
        return items if opener == "[" else pairs

    def whole(self) -> Yaml:
        found = self.value()
        if self._peek():
            raise AdapterError(f"text after a bracket: {self.text[:40]}")
        return found


class _Reader:
    def __init__(self, text: str) -> None:
        self.raw = text.splitlines()
        self.lines = []
        for number, raw in enumerate(self.raw):
            plain = _without_comment(raw)
            if plain.strip() and plain.strip() != "---":
                if "\t" in plain[: len(plain) - len(plain.lstrip())]:
                    raise AdapterError(f"line {number + 1} is indented with a tab")
                self.lines.append(_Line(number, len(plain) - len(plain.lstrip()), plain.strip()))
        self.at = 0

    def _line(self) -> _Line | None:
        return self.lines[self.at] if self.at < len(self.lines) else None

    def _literal(self, indent: int) -> str:
        """The lines of a `|` block, comments and all."""
        first = self.lines[self.at - 1].number + 1
        end = first
        while end < len(self.raw) and (
            not self.raw[end].strip() or len(self.raw[end]) - len(self.raw[end].lstrip()) > indent
        ):
            end += 1
        while (line := self._line()) and line.number < end:
            self.at += 1
        rows = self.raw[first:end]
        margin = min((len(r) - len(r.lstrip()) for r in rows if r.strip()), default=0)
        return "\n".join(row[margin:] for row in rows).rstrip("\n") + "\n"

    def _after(self, rest: str, indent: int) -> Yaml:
        """What stands behind `key:`, there or on the lines below."""
        if rest in ("|", "|-", "|+"):
            return self._literal(indent)
        if rest:
            return _Flow(rest).whole() if rest[0] in "[{" else scalar(rest)
        line = self._line()
        if line and (line.indent > indent or line.indent == indent and line.text.startswith("- ")):
            return self.block(line.indent)
        return None

    def block(self, indent: int) -> Yaml:
        line = self._line()
        if line.text.startswith("- ") or line.text == "-":
            return self._list(indent)
        if _KEY.match(line.text):
            return self._map(indent)
        self.at += 1
        return self._after(line.text, indent)

    def _map(self, indent: int) -> dict[str, Yaml]:
        found: dict[str, Yaml] = {}
        while (line := self._line()) and line.indent == indent and not line.text.startswith("- "):
            match = _KEY.match(line.text)
            if not match:
                raise AdapterError(f"line {line.number + 1} is no `key: value`: {line.text[:40]}")
            self.at += 1
            found[str(match[1]).strip("\"'")] = self._after(line.text[match.end() :], indent)
        return found

    def _list(self, indent: int) -> list[Yaml]:
        found = []
        while (line := self._line()) and line.indent == indent and line.text[:2] in ("- ", "-"):
            rest = line.text[1:].lstrip()
            if not rest:
                self.at += 1
                found.append(self._after("", indent))
                continue
            inner = indent + len(line.text) - len(rest)  # the item goes on below, that far in
            self.lines[self.at] = _Line(line.number, inner, rest)
            found.append(self.block(inner))
        return found


def parse_yaml(text: str) -> Yaml:
    reader = _Reader(text)
    if not reader.lines:
        return None
    found = reader.block(reader.lines[0].indent)
    if line := reader._line():
        raise AdapterError(f"line {line.number + 1} is out of place: {line.text[:40]}")
    return found
