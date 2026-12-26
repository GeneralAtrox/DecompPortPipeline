"""What a file of an Xbox 360 project says openly, so that its macros hide nothing: definitions that any
other may replace, by the words that the kit has for them, and the vector loads and stores that are
macros of casts in the kit of 14.00.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping, Sequence

from modes.lint_text import line_of
from modes.mode_a_lint import ANY_COPY

# In <winnt.h>, <guiddef.h>, <xobjbase.h>, <comdecl.h>, <xboxmath.h>, <xnamath.h>, <d3d9.h>, <xgraphics.h>
# and <fxl.inl>, with what a macro puts before the name that it is given.
_KIT_WORDS = {
    "DECLSPEC_SELECTANY": "", "XMGLOBALCONST": "", "D3DCONST": "", "XGCONST": "", "FXLCONST": "",
    "DEFINE_GUID": "", "DEFINE_OLEGUID": "", "EXTERN_GUID": "", "DEFINE_CLSID": "CLSID_", "DEFINE_IID": "IID_",
}  # fmt: skip
_KIT_WORD = re.compile(rf"\b(?:{'|'.join(_KIT_WORDS)})\b")
_WORD = re.compile(r"[A-Za-z_]\w*")
_INNERMOST = re.compile(r"\([^(){}\[\]]*\)|\{[^(){}\[\]]*\}|\[[^(){}\[\]]*\]")
_LAST_WORD = re.compile(r"([A-Za-z_]\w*)\W*$")
_MACRO = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)([^\n]*)", re.M)
_VECTOR_WORDS = frozenset({"__lvx", "__stvx"})
# `*((__vector4*)((char*)(base) + (offset)))`, and the same of `reinterpret_cast`, up to the base.
_VECTOR = re.compile(
    r"\*\s*\(\s*(?:\(\s*__vector4\s*\*\s*\)\s*\(\s*\(\s*char\s*\*\s*\)"
    r"|reinterpret_cast\s*<\s*(?P<const>const\s+)?__vector4\s*\*\s*>\s*\(\s*"
    r"reinterpret_cast\s*<\s*(?(const)const\s+)char\s*\*\s*>)\s*(?=\()"
)
_PLUS, _END = re.compile(r"\s*\+\s*(?=\()"), re.compile(r"\s*\)\s*\)")
_ADDRESS_OF = re.compile(r"(?<!&)&[\s(]*$")
Row = tuple[str, int, str]  # file, number, code of a line


def replaceable(code: str) -> Iterator[tuple[int, frozenset[str]]]:
    """(line, the names that it declares) of each definition that any other may replace."""
    for found in ANY_COPY.finditer(code):
        opened = _statement_end(code, found.end()) + 1  # behind the specifier
        rest = code[opened : _statement_end(code, opened)]
        while (flat := _INNERMOST.sub(" ", rest)) != rest:
            rest = flat
        names = (_LAST_WORD.search(part.split("=")[0]) for part in rest.split(","))
        yield line_of(code, found.start()), frozenset(name[1] if name else "" for name in names)


def _statement_end(code: str, at: int) -> int:
    """The next `;`, or the bracket that closes one from before `at`."""
    depth = 0
    for mark in re.compile(r"[(){};]").finditer(code, at):
        depth += (mark[0] in "({") - (mark[0] in ")}")
        if depth < 0 or mark[0] == ";" and not depth:
            return mark.start()
    return len(code)


def said_replaceable(code: str) -> dict[int, list[frozenset[str]]]:
    """For each line of a header as it is written, the words of each such definition that begins there."""
    said: dict[int, list[frozenset[str]]] = {}
    for found in (*ANY_COPY.finditer(code), *_KIT_WORD.finditer(code)):
        behind = found.end() if found[0] in _KIT_WORDS else _statement_end(code, found.end()) + 1
        statement = code[code.rfind("\n", 0, found.start()) + 1 : _statement_end(code, behind)]
        before = _KIT_WORDS.get(found[0], "")
        words = {word for own in _WORD.findall(statement) for word in (own, before + own)}
        said.setdefault(line_of(code, found.start()), []).append(frozenset(words))
    return said


def not_said(made: Iterable[frozenset[str]], said: Sequence[frozenset[str]]) -> int:
    """How many of the definitions that a line gives, by the names that they declare, it does not say. Each
    that it says stands for one, and only for one whose names it has."""
    left, missing = sorted(said, key=len), 0
    for names in made:
        fitting = next((own for own in left if names <= own), None)
        if fitting is None:
            missing += 1
        else:
            left.remove(fitting)
    return missing


def _vector_words(texts: Iterable[str]) -> frozenset[str]:
    """The kit's two words and every macro of the project that openly says one of them."""
    bodies = [(name, set(_WORD.findall(body))) for text in texts for name, body in _MACRO.findall(text)]
    words = set(_VECTOR_WORDS)
    while more := {name for name, body in bodies if name not in words and body & words}:
        words |= more
    return frozenset(words)


def _closing(code: str, at: int) -> int:
    """Behind the parenthesis that closes the one at `at`, or -1."""
    depth = 0
    for mark in re.compile(r"[()]").finditer(code, at):
        depth += 1 if mark[0] == "(" else -1
        if not depth:
            return mark.end()
    return -1


def with_vector_words(rows: Sequence[Row], text: str, headers: Mapping[str, str]) -> str:
    """The code of a source with `__lvx(base, offset)` again where the kit's macro gives its casts, which
    are exactly these, and the source, which is `text` as it is written, has the word there. An address of
    what is loaded is no load. Every line keeps its number."""
    code, words, lines = "\n".join(row[2] for row in rows), _vector_words((text, *headers.values())), text.split("\n")
    pieces, at = [], 0
    for found in _VECTOR.finditer(code):
        base_end = _closing(code, found.end())
        plus = _PLUS.match(code, base_end) if base_end > 0 else None
        offset_end = _closing(code, plus.end()) if plus else -1
        end = _END.match(code, offset_end) if offset_end > 0 else None
        if not end or _ADDRESS_OF.search(code, max(0, found.start() - 80), found.start()):
            continue
        row = line_of(code, found.start()) - 1
        first = rows[row][1]  # a use of a macro over several lines is all on the first of them
        behind = next((number for _, number, own in rows[row + 1 :] if own.strip()), len(lines) + 1)
        if words.isdisjoint(_WORD.findall("\n".join(lines[first - 1 : max(first, behind - 1)]))):
            continue
        for start, stop, new in ((found.start(), found.end(), "__lvx("), (base_end, plus.end(), ", "), (offset_end, end.end(), ")")):
            pieces.append((start, stop, new + "\n" * code.count("\n", start, stop)))
    made = []
    for start, stop, new in sorted(pieces):  # one can be in the base of another
        made += [code[at:start], new]
        at = stop
    return "".join((*made, code[at:]))
