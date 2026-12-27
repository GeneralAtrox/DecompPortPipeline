"""C and C++ text as the Mode A lint reads it: without comments and strings, one arm of each `#if`
at a time, and cut into functions.

Real files are the input, with macros and unfinished arms in them. So nothing here fails on text
that it cannot read; it leaves that part out.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cached_property
from typing import Iterator, Literal, NamedTuple

from core.c_phases import replace_trigraphs

_SPLICED = re.compile(r"(?:[^\n]*\\[ \t]*\n)+[^\n]*")
_SPLICE = re.compile(r"\\[ \t]*\n")
_LITERAL = re.compile(
    r"//[^\n]*|/\*.*?(?:\*/|\Z)|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.DOTALL
)
_CONDITION = re.compile(r"[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b")
_TOKEN = re.compile(
    r"\.?\d(?:[eEpP][+-]|[\w.])*|[A-Za-z_$][\w$]*|->|::|\+\+|--|<<=|>>=|<<|>>|[-+*/%&|^=!<>]=|&&|\|\||\S"
)
CONTROL = frozenset("if for while switch return sizeof catch do else".split())
_BESIDE = frozenset(  # words with a parenthesis of their own beside a function's name
    "__declspec _declspec __attribute__ __attribute throw".split()
)
_NEEDLESS = re.compile(r"\b(?:const|volatile|struct|class|register|static)\b")
_POINTER = re.compile(
    r"(?:^|(?<=[;{}(,:]))\s*([A-Za-z_][\w:]*(?:\s+(?:char|int|short|long))*(?:<[^<>;]*>)?)\s*"
    r"((?:[*&]\s*(?:(?:const|volatile)\b\s*)*)+)([A-Za-z_]\w*)\s*(?=[=;,)\[:({])"
)
_PLAIN = re.compile(
    r"(?:^|(?<=[;{}(,:]))\s*((?:::)?[A-Za-z_][\w:]*(?:\s+(?:char|int|short|long))*)\s+([A-Za-z_]\w*)\s*(?=[=;,)\[({])"
)


@dataclass(frozen=True)
class Finding:
    """`ban` refuses the source; `review` is something that only a person can judge."""

    rule: str
    line: int
    text: str
    severity: Literal["ban", "review"] = "ban"


class Word(NamedTuple):
    text: str
    start: int


def joined(text: str) -> str:
    """The text with spliced lines joined; every line after them keeps its number."""

    def one(match: re.Match[str]) -> str:
        whole, count = _SPLICE.subn("", match[0])
        return whole + "\n" * count

    return _SPLICED.sub(one, replace_trigraphs(text.replace("\r\n", "\n")))


def blanked(text: str) -> str:
    """The text without what comments and literals hold. Every other character keeps its place."""

    def blank(match: re.Match[str]) -> str:
        inside = re.sub(r"[^\n]", " ", match[0])
        return inside if match[0][0] == "/" else match[0][0] + inside[1:-1] + match[0][-1]

    return _LITERAL.sub(blank, text)


def comments(text: str) -> Iterator[tuple[int, str]]:
    """(offset, comment) of each comment."""
    for match in _LITERAL.finditer(text):
        if match[0][0] == "/":
            yield match.start(), match[0]


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def views(code: str) -> list[str]:
    """The code once for each arm of its `#if`s, without preprocessor lines, all in their places."""
    lines, counts, pending = code.split("\n"), {}, []
    for number, line in enumerate(lines):
        if not (found := _CONDITION.match(line)):
            continue
        if found[1].startswith("if"):
            pending.append(number)
            counts[number] = 1
        elif pending and found[1] in ("elif", "else"):
            counts[pending[-1]] += 1
        elif pending:
            pending.pop()
    return list(dict.fromkeys(_view(lines, counts, arm) for arm in range(max(counts.values(), default=1))))


def _view(lines: list[str], counts: dict[int, int], arm: int) -> str:
    """With arm number `arm` of each `#if`, or its last one."""
    kept, stack = [], []
    for number, line in enumerate(lines):
        if found := _CONDITION.match(line):
            if found[1].startswith("if"):
                stack.append([0, min(arm, counts[number] - 1)])
            elif stack and found[1] in ("elif", "else"):
                stack[-1][0] += 1
            elif stack:
                stack.pop()
        is_code = not line.lstrip().startswith("#") and all(at == want for at, want in stack)
        kept.append(line if is_code else " " * len(line))
    return "\n".join(kept)


def words_of(code: str, lo: int = 0, hi: int | None = None) -> list[Word]:
    return [Word(m[0], m.start()) for m in _TOKEN.finditer(code, lo, len(code) if hi is None else hi)]


def closing(words: list[Word], at: int) -> int:
    """Where the bracket at `at` closes, or the end of the words."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    opener, closer, depth = words[at].text, pairs[words[at].text], 0
    for index in range(at, len(words)):
        depth += (words[index].text == opener) - (words[index].text == closer)
        if not depth:
            return index
    return len(words)


Fields = dict[str, tuple[str, int]]


def record_fields(records: dict[str, Fields], scope: str, name: str) -> Fields | None:
    """Prefer a lexical owner. A short name alone must identify a unique record."""
    while scope:
        if (key := scope + "::" + name) in records:
            return records[key]
        scope = scope.rpartition("::")[0]
    if name in records:
        return records[name]
    if "::" not in name:
        matches = [fields for key, fields in records.items() if key.endswith("::" + name)]
        if len(matches) == 1:
            return matches[0]
    return None


@dataclass(frozen=True)
class Function:
    """`words` are those between the braces of the body."""

    name: str
    offset: int
    parameters: str
    body: str
    words: list[Word] = field(repr=False, compare=False)
    members: Fields | None = field(default=None, repr=False, compare=False)
    records: dict[str, Fields] = field(default_factory=dict, repr=False, compare=False)
    scope: str = ""
    body_start: int = 0

    @cached_property
    def declarations(self) -> dict[str, tuple[str, int, int]]:
        """Type, pointer depth (-1 for a value) and declaration offset for alias lookup."""
        found = {}
        for text, offset in ((self.parameters, None), (self.body, self.body_start)):
            clean = _NEEDLESS.sub(lambda m: " " * len(m[0]), text)
            for pattern in (_POINTER, _PLAIN):
                for match in pattern.finditer(clean):
                    base, *stars, name = match.groups()
                    if base not in CONTROL and base not in ("delete", "new", "goto", "case"):
                        depth = stars[0].count("*") if stars else -1
                        at = self.offset if offset is None else offset + match.start()
                        found[name] = " ".join(base.split()), depth, at
        return found

    @cached_property
    def pointers(self) -> Fields:
        return {name: (base, depth) for name, (base, depth, _) in self.declarations.items() if depth >= 0}

    @cached_property
    def values(self) -> dict[str, str]:
        return {name: base for name, (base, depth, _) in self.declarations.items() if depth < 0}


def _header(words: list[Word], lo: int, brace: int) -> tuple[int, int] | None:
    """The name and the `(` of the function whose body opens at `brace`; None where it is a class,
    a namespace, a list of values, or the like."""
    at = lo
    while at < brace:
        text = words[at].text
        if text == "=" and words[at - 1].text != "operator":
            return None
        if text == "(":
            before = words[at - 1].text if at > lo else ""
            if before in _BESIDE:
                at = closing(words, at) + 1
                continue
            is_name = re.fullmatch(r"[A-Za-z_]\w*", before) and before not in CONTROL
            return (at - 1, at) if is_name or "operator" in (w.text for w in words[lo:at]) else None
        at += 1
    return None


_SCOPE = re.compile(
    r"\b(?:class|struct|union)\s+(\w+)\s*(?:final\s*)?(?::[^;{}]*)?\{"
    r"|\bnamespace\s+(\w+(?:\s*::\s*\w+)*)\s*\{"
)
_ATTRIBUTES = _BESIDE | {"alignas", "_Alignas"}


def _fields(words: list[Word], at: int, end: int) -> dict[str, tuple[str, int]]:
    """Read direct data members. Skip parameter lists, initializers and nested bodies."""
    fields = {}
    base = ""
    head: list[str] = []
    while at < end:
        text = words[at].text
        if text in ("(", "{", "["):
            begin = at
            at = closing(words, at)
            if text == "[" and begin + 1 < end and words[begin + 1].text == "[":
                pass
            elif text == "(" and head and head[-1] in _ATTRIBUTES:
                head.pop()
            elif text == "(" and (not head or head[-1] in ("*", "&") or len(head) == 1):
                inner = [w.text for w in words[begin + 1:at] if w.text not in ("(", ")")]
                if inner and inner[-1].isidentifier() and all(t in ("*", "&") for t in inner[:-1]):
                    head.extend(inner)
                else:
                    head.append("(")
            elif text == "{":
                if "(" in head or not head:  # inline function or nested record
                    head.clear()
                    base = ""
            else:
                head.append(text)
        elif text == "::" and head == ["std"]:
            head.clear()
        elif text in (";", ":", ","):
            decl = head[:head.index("=")] if "=" in head else head
            if not {"(", "typedef", "using"}.intersection(decl):
                names = [w for w in decl if w.isidentifier()]
                if len(names) >= 2:
                    base = " ".join(names[:-1])
                if base and names:
                    # An array already names storage, even when its elements are objects.
                    fields[names[-1]] = (base + "[]", 0) if "[" in decl else (base, decl.count("*"))
            head.clear()
            if text != ",":
                base = ""
        elif not _NEEDLESS.fullmatch(text) and text not in ("mutable", "constexpr"):
            head.append(text)
        at += 1
    return fields


def _classes(view: str, words: list[Word]) -> tuple[dict[str, Fields], dict[int, str]]:
    """Map named opening braces to their qualified scopes and records to their fields."""
    records, scopes, stack = {}, {}, []
    at = 0
    for match in _SCOPE.finditer(view):
        while at < len(words) and words[at].start < match.end() - 1:
            at += 1
        if at >= len(words) or words[at].text != "{" or (end := closing(words, at)) >= len(words):
            continue
        while stack and stack[-1][0] < at:
            stack.pop()
        name = match[1] or "".join(match[2].split())
        scopes[at] = (stack[-1][1] + "::" if stack else "") + name
        stack.append((end, scopes[at]))
        if match[1]:
            records[scopes[at]] = _fields(words, at + 1, end)
    return records, scopes


def functions(view: str) -> Iterator[Function]:
    """Every function that the text defines, also those inside a class."""
    words = words_of(view)
    records, scopes = _classes(view, words)
    stack = [""]
    start = at = 0
    while at < len(words):
        text = words[at].text
        if text == "{" and (header := _header(words, start, at)):
            name, opening = header
            end = closing(words, at)
            close = min(closing(words, opening), len(words) - 1)
            qualified = words[name].text
            while name - 2 >= start and words[name - 1].text in ("::", "~"):
                step = 1 if words[name - 1].text == "~" else 2
                qualified = "".join(w.text for w in words[name - step : name]) + qualified
                name -= step
            last = words[end].start if end < len(words) else len(view)
            owner = qualified.rpartition("::")[0]
            scope = stack[-1]
            members = record_fields(records, scope, owner) if owner else records.get(scope)
            yield Function(
                qualified, words[name].start, view[words[opening].start : words[close].start + 1],
                view[words[at].start : last + 1], words[at + 1 : end], members, records,
                "::".join(filter(None, (scope, owner))), words[at].start,
            )  # fmt: skip
            at = end
        elif text == "{":
            stack.append(scopes.get(at, stack[-1]))
        elif text == "}" and len(stack) > 1:
            stack.pop()
        if text in (";", "{", "}") or text == ":" and words[at - 1].text in (
            "public", "private", "protected"
        ):  # fmt: skip
            start = at + 1
        at += 1
