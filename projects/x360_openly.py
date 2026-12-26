"""What a file of an Xbox 360 project says openly, so that its macros hide nothing: the names of the
definitions that any other may replace, also by the words that the kit has for them.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence

from modes.lint_text import closing, line_of, words_of
from modes.mode_a_lint import ANY_COPY
from projects.x360_used import NAME, angle

# In <winnt.h>, <guiddef.h>, <xobjbase.h>, <comdecl.h>, <xboxmath.h>, <xnamath.h>, <d3d9.h>, <xgraphics.h>
# and <fxl.inl>. A macro is given the name, and has here what it puts before it; the others are for a
# declaration.
_KIT_WORDS = {
    "DECLSPEC_SELECTANY": None, "XMGLOBALCONST": None, "D3DCONST": None, "XGCONST": None, "FXLCONST": None,
    "DEFINE_GUID": "", "DEFINE_OLEGUID": "", "EXTERN_GUID": "", "DEFINE_CLSID": "CLSID_", "DEFINE_IID": "IID_",
}  # fmt: skip
_KIT_WORD = re.compile(rf"\b(?:{'|'.join(_KIT_WORDS)})\b")
_ARGUMENT = re.compile(r"\s*\(\s*([A-Za-z_]\w*)\s*[,)]")
Row = tuple[str, int, str]  # file, number, code of a line
# No name of a variable: what a type is made of, and what can stand beside one.
_NO_NAME = frozenset(
    "auto bool char class const double enum explicit extern far float friend inline int long mutable near operator register "
    "short signed static struct template this typedef typename union unsigned using virtual void volatile wchar_t "
    "__interface __int8 __int16 __int32 __int64 __w64 __wchar_t __cdecl __stdcall __fastcall __thiscall __clrcall _cdecl "
    "_stdcall _fastcall __inline _inline __forceinline __restrict __unaligned __ptr32 __ptr64 __declspec _declspec "
    "__attribute__ __attribute __based __pragma __align __extension__".split()
)
_BESIDE = frozenset("__declspec _declspec __attribute__ __attribute __based __pragma __align".split())  # with `(...)`


def replaceable(code: str) -> Iterator[tuple[int, frozenset[str]]]:
    """(line, the names that it declares) of each definition that any other may replace."""
    for found in ANY_COPY.finditer(code):
        yield line_of(code, found.start()), _behind(code, found.end())


def _behind(code: str, at: int) -> frozenset[str]:
    """The names that a statement declares behind the specifier that `at` is in."""
    opened = _statement_end(code, at) + 1
    return declared_names(code[opened : _statement_end(code, opened)])


def declared_names(code: str) -> frozenset[str]:
    """`g_n` and `g_fn` of `int (g_n) = 0, (*g_fn)(int count) = 0`. Of `T (g_n)` and of `T g_n(k_most)`
    nothing here tells which word is a type, so both words are given. "" stands for a name that is
    missing, so that no line of a header can say it."""
    words, found, at = words_of(code), set(), 0
    while at <= len(words):
        outside, inside, is_value = "", None, False
        while at < len(words) and (text := words[at].text) != ",":
            if text in ("(", "[", "{"):
                end = closing(words, at)
                is_group = text == "(" and not (at and words[at - 1].text in _BESIDE)
                if is_group and not is_value and inside is None:
                    inside = declared_names(code[words[at].start + 1 : words[end].start if end < len(words) else len(code)])
                at = end + 1
            elif text == "<" and not is_value:
                at = angle(words, at, len(words))
            else:
                is_value |= text == "="
                if not is_value and NAME.fullmatch(text) and text not in _NO_NAME:
                    outside = text
                at += 1
        names = {outside, *(inside or ())} - {""}
        found |= names or {""}
        at += 1
    return frozenset(found)


def _statement_end(code: str, at: int) -> int:
    """The next `;`, or the bracket that closes one from before `at`."""
    depth = 0
    for mark in re.compile(r"[(){};]").finditer(code, at):
        depth += (mark[0] in "({") - (mark[0] in ")}")
        if depth < 0 or mark[0] == ";" and not depth:
            return mark.start()
    return len(code)


def said_replaceable(code: str) -> dict[int, list[frozenset[str]]]:
    """For each line of a header as it is written, the names of each such definition that begins there."""
    said: dict[int, list[frozenset[str]]] = {}
    for found in (*ANY_COPY.finditer(code), *_KIT_WORD.finditer(code)):
        if found[0] not in _KIT_WORDS:
            names = _behind(code, found.end())
        elif (before := _KIT_WORDS[found[0]]) is None:
            names = declared_names(code[found.end() : _statement_end(code, found.end())])
        else:
            given = _ARGUMENT.match(code, found.end())
            names = frozenset({before + given[1]} if given else ())
        said.setdefault(line_of(code, found.start()), []).append(names)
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
