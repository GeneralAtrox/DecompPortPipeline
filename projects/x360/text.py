"""A source file of an Xbox 360 project as the compiler reads it: with the project's headers in it,
and with every macro replaced.

Which arm of an `#if` counts is not known, so the text is given for each of them.
"""
from __future__ import annotations

import posixpath
import re
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from core.cxx.c_phases import control_byte, lone_return
from modes.mode_a.lint_text import Word, blanked, comments, joined, line_of, views, words_of
from projects.x360.macros import Expander, Macros, TextTooLarge, flag_macros

_INCLUDE = re.compile(r"^[ \t]*#[ \t]*include\b[ \t]*(.*)$", re.M)
_BLANKS = str.maketrans("\v\f", "  ")  # to the compiler, also in a directive
# `cl.exe` joins lines only where the `\` is the very last thing in one; `joined` also with blanks behind it.
_NO_JOINT = re.compile(r"\\(?=[ \t\v\f]+\r?\n)")
_TRIGRAPH = re.compile(r"\?(?:\\\r?\n)*\?(?:\\\r?\n)*[/=]")  # of a `\` or a `#`
_DIRECTIVE = re.compile(r"[ \t]*(?:#|%:)")
_LINE_MARK = re.compile(r"^[ \t]*#[ \t]*(?:line\b|\d)", re.M)
_QUOTED = re.compile(r"[\"<]([^\">]+)[\">]")
_CONDITION = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b", re.M)
_OTHER_LETTER = re.compile(r"\\u([0-9A-Fa-f]{4})|([^\x00-\x7f])")
_DIGRAPHS = {"%:": "# ", "<%": "{ ", "%>": " }"}
_ONCE = re.compile(r"\s*#[ \t]*pragma[ \t]+once\b")
_GUARD = re.compile(
    r"\s*#[ \t]*(?:ifndef[ \t]+|if[ \t]*![ \t]*defined[ \t]*\(?[ \t]*)(\w+)[ \t]*\)?[ \t]*\n\s*#[ \t]*define[ \t]+\1\b"
)
_MOST_WORDS, _MOST_TEXT, _DEEPEST = 1_000_000, 32_000_000, 32
_STAGED = re.compile(r"^(?:.*/)?i/")  # how the folder that the compiler gets can be said


class UnreadableText(ValueError):
    """A file that the compiler can read in another way than this module. `line` is in the source."""

    def __init__(self, why: str, line: int) -> None:
        super().__init__(why)
        self.line = line


@dataclass
class Whole:
    """The code of a source with its headers in place, without comments and what literals hold."""

    code: str = ""
    parts: list[tuple[int, str, str, int]] = field(default_factory=list)  # (start, file, its code, from where)

    @property
    def files(self) -> frozenset[str]:
        return frozenset(path for _, path, _, _ in self.parts)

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


def _guard(name: str, code: str, all_code: str) -> str:
    """What keeps a header from being read twice: "pragma", the name of a macro, or "" for nothing.
    A macro that is not called after the header can be one that the kit has too."""
    if _ONCE.match(code):
        return "pragma"
    if not (guard := _GUARD.match(code)) or re.search(rf"#[ \t]*undef[ \t]+{guard[1]}\b|\bpop_macro\b", all_code):
        return ""
    stem = posixpath.basename(_plain(name)).split(".")[0]
    if stem.replace("_", "").replace("-", "") not in guard[1].casefold().replace("_", ""):
        return ""
    depth, lines = 0, code.rstrip().split("\n")
    for number, line in enumerate(lines, 1):
        kind = found[1] if (found := _CONDITION.match(line)) else ""
        if depth == 1 and kind in ("elif", "else"):
            return ""
        depth += kind.startswith("if") - (kind == "endif")
        if kind == "endif" and not depth:
            return guard[1] if number == len(lines) else ""
    return ""


def with_headers(text: str, path: str, headers: Mapping[str, str]) -> Whole:
    """`headers` are by the name in `#include`. One that is not among them is the kit's. Raises
    TextTooLarge for headers without end, as one is that includes itself and is not guarded, and
    UnreadableText for a file of these that the compiler can read in another way."""
    known = {_plain(name): name for name in headers}
    codes = {name: _read(content) for name, content in ((path, text), *headers.items())}
    all_code = "\n".join(code for _, code in codes.values())
    guards = {name: _guard(name, codes[name][1], all_code) for name in headers}
    whole, pieces, seen, size = Whole(), [], set(), 0

    def found(name: str, around: tuple[str, ...]) -> str | None:
        plain = _plain(name)
        folders = [posixpath.dirname(own) for own in reversed(around)]  # of each file that includes the next
        for wanted in (plain, _STAGED.sub("", plain)):
            for candidate in (*(_plain(posixpath.join(folder, wanted)) for folder in folders), wanted):
                if candidate in known:
                    return known[candidate]
        return next((known[own] for own in sorted(known, key=len) if own.endswith("/" + plain)), None)

    def add(own: str, code: str, begin: int, end: int) -> None:
        nonlocal size
        whole.parts.append((size, own, code, begin))
        pieces.append(code[begin:end])
        size += end - begin
        if size > _MOST_TEXT:
            raise TextTooLarge("the headers come to too much text")

    def read(own: str, around: tuple[str, ...], is_sure: bool) -> None:
        """`is_sure` is where no `#if` can leave the file out, so that it is not read again."""
        if fault := _unreadable(text if own == path else headers[own]):
            line, why = fault
            raise UnreadableText(why, line) if own == path else UnreadableText(f"{own}:{line}: {why}", 1)
        (full, code), at = codes[own], 0
        least = guards.get(own, "") not in ("", "pragma")
        around = (*around, own)
        for line in _INCLUDE.finditer(code):
            quoted = _QUOTED.match(full, line.start(1))
            # A name that a macro gives can be that of any header.
            names = [found(quoted[1], around)] if quoted else list(headers)
            kinds = [found[1] for found in _CONDITION.finditer(code, 0, line.start())]
            is_always = sum(kind.startswith("if") - (kind == "endif") for kind in kinds) <= least
            for name in names:
                if name is None or name in seen or guards[name] and name in around:
                    continue
                if name in around or len(around) > _DEEPEST:
                    raise TextTooLarge(f"{name} includes itself again and again")
                if guards[name] and is_sure and is_always and quoted:
                    seen.add(name)
                add(own, code, at, max(at, line.start()))
                read(name, around, is_sure and is_always and bool(quoted))
                at = line.end()
        add(own, code, at, len(code))

    read(path, (), True)
    whole.code = "".join(pieces)
    return whole


def unread_headers(text: str, path: str, headers: Mapping[str, str], compiled: Iterable[str]) -> list[str]:
    """The headers that the compiler has read and that are not in the text that is judged."""
    try:
        others = {name: content for name, content in headers.items() if name != path}  # as the lint reads it
        found = {_plain(name) for name in with_headers(text, path, others).files - {path}}
    except TextTooLarge as error:
        return [str(error)]
    return sorted(name for name in compiled if _plain(name) not in found)


def _unreadable(content: str) -> tuple[int, str] | None:
    """(line, why) of the first character that MSVC skips, so that it hides a directive or a name: a
    zero byte anywhere, a carriage return alone around a `#`, a byte-order mark at the start. Or of a
    trigraph that joins lines or starts a directive for 14.00, and is only text for 16.00. Or of a
    directive that gives the lines behind it another file. No source needs any of them."""

    def why(text: str) -> str | None:
        data = text.encode("utf-8", "replace")
        return control_byte(data) or lone_return(data) or ("a byte-order mark: save it without" if "\ufeff" in text else None)

    if not why(content):
        if found := _TRIGRAPH.search(content):
            return line_of(content, found.start()), "a trigraph, which not every compiler replaces"
        code = _read(content)[1]
        found = _LINE_MARK.search(code)
        return (line_of(code, found.start()), "a `#line`, which hides where the text is from") if found else None
    lines = content.replace("\r\n", "\n").split("\n")  # a carriage return that is left is alone
    return next((number, said) for number, line in enumerate(lines, 1) if (said := why(line)))


def without_loose_joints(text: str) -> str:
    """The text for `joined`, which then joins the lines that the compiler joins and no others: a
    backslash with blanks behind it is one character like any other, and here one that means nothing."""
    return _NO_JOINT.sub("@", text)


def _read(content: str) -> tuple[str, str]:
    """A file with its lines joined, and its code alone: without comments and what literals hold."""
    text = _on_one_line(joined(without_loose_joints(content + "\n")).translate(_BLANKS))
    full = _OTHER_LETTER.sub(lambda m: f"_u{(m[1] or f'{ord(m[2]):04x}').lower()}_", text)
    return full, re.sub("%:|<%|%>", lambda m: _DIGRAPHS[m[0]], blanked(full))


def code_of(content: str) -> str:
    """The code of a file as the compiler reads it, with its directives."""
    return _read(content)[1]


def _on_one_line(text: str) -> str:
    """The text with each directive on one line, also where a comment in it goes on over several: to
    the compiler a comment is a blank. Every line after the directive keeps its number."""
    code, found, at, taken = blanked(text), [], 0, 0

    def add(end: int) -> None:
        nonlocal taken
        line_end = code.find("\n", at, end) if taken else -1
        if line_end < 0:
            found.append(text[at:end])
            return
        found.append(text[at:line_end] + "\n" * taken + text[line_end:end])
        taken = 0

    for start, comment in comments(text):
        if "\n" not in comment:
            continue
        add(start)
        at = start
        if taken or _DIRECTIVE.match(code, code.rfind("\n", 0, start) + 1, start):
            found.append(" ")
            at, taken = start + len(comment), taken + comment.count("\n")
    add(len(text))
    return "".join(found)


def _plain(name: str) -> str:
    return posixpath.normpath(name.replace("\\", "/")).casefold()


def arms_together(code: str) -> list[str]:
    """The code with all arms of its `#if`s at once: something in one arm of the first can belong to
    something in another arm of the second. Arms that open or close a bracket that is not their own
    exclude each other, so of these there is one at a time. Every word keeps its place."""
    lines, open_ifs, groups = code.split("\n"), [], []
    inside: list[list[tuple[int, int]]] = []  # for each line the arms that it is in
    for line in lines:
        kind = found[1] if (found := _CONDITION.match(line)) else ""
        if kind.startswith("if"):
            open_ifs.append(len(groups))
            groups.append([[0, 0, 0]])
        elif open_ifs and kind in ("elif", "else"):
            groups[open_ifs[-1]].append([0, 0, 0])
        elif open_ifs and kind == "endif":
            open_ifs.pop()
        is_code = not line.lstrip().startswith("#")
        inside.append([(own, len(groups[own]) - 1) for own in open_ifs] if is_code else [(-1, 0)])
        for own in open_ifs if is_code else ():
            for at, (opening, end) in enumerate(("()", "[]", "{}")):
                groups[own][-1][at] += line.count(opening) - line.count(end)
    split = {own: len(arms) for own, arms in enumerate(groups) if any(any(arm) for arm in arms) and len(arms) > 1}

    def is_shown(arms: list[tuple[int, int]], wanted: int) -> bool:
        return all(own >= 0 and (own not in split or arm == min(wanted, split[own] - 1)) for own, arm in arms)

    return ["\n".join(line if is_shown(arms, wanted) else " " * len(line) for line, arms in zip(lines, inside))
            for wanted in range(max(split.values(), default=1))]  # fmt: skip


def readings(whole: Whole, kept: re.Pattern[str], flags: Sequence[str] = ()) -> Iterator[list[Word]]:
    """The words of the text for each arm of its `#if`s and each way to replace its macros, and once
    as they are. What a macro gives is at the place where the macro is used. A name that `kept`
    matches stays, whatever it is defined as."""
    macros = Macros(whole.code, kept, flag_macros(flags))
    expander = Expander(macros)
    for view in dict.fromkeys((*views(whole.code), *arms_together(whole.code))):
        words = words_of(view)
        parts = expander.ways(words)
        count = max(map(len, parts), default=1)
        if count * len(words) > _MOST_WORDS:
            raise TextTooLarge("the macros can be replaced in too many ways")
        for way in range(count):
            yield [word for part in parts for word in part[min(way, len(part) - 1)]]
            if count > 1:  # and with every other way before it: another use can need another one
                yield [word for part in parts for own in _together(part, way) for word in own]
        if any(macros.knows(word.text) for word in words):
            yield words


def _together(ways: Sequence[Sequence[Word]], last: int) -> Sequence[Sequence[Word]]:
    """All ways of one use, unless one of them would leave a bracket open."""
    last = min(last, len(ways) - 1)
    for opening, end in ("()", "[]", "{}"):
        if any(sum((word.text == opening) - (word.text == end) for word in way) for way in ways):
            return [ways[last]]
    return [*ways[last + 1 :], *ways[: last + 1]]
