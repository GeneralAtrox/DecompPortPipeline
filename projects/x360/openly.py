"""What a file of an Xbox 360 project says openly, so that its macros hide nothing: the names of the
definitions that any other may replace, also by the words that the kit has for them.
"""
from __future__ import annotations

import re
from collections.abc import Container, Iterable, Iterator, Sequence

from modes.mode_a.lint_text import Word, closing, line_of, words_of
from modes.mode_a.lint import ANY_COPY
from projects.x360.macros import Macro, definitions, flag_macros
from projects.x360.text import code_of
from projects.x360.used import NAME, angle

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
_CLASS = frozenset("class enum struct typename union __interface".split())  # with a name of its own behind it
_TYPES = frozenset(
    "auto bool char double float int long short signed unsigned void wchar_t __int8 __int16 __int32 __int64 _int8 _int16 _int32 "
    "_int64 __w64 __wchar_t __vector4".split()
)
_IN_DECLARATOR = frozenset(
    "const far near volatile __cdecl __stdcall __fastcall __thiscall __clrcall _cdecl _stdcall _fastcall __restrict __unaligned "
    "__ptr32 __ptr64".split()
)
_BESIDE = frozenset(  # with `(...)`
    "__declspec _declspec __attribute__ __attribute __based _based __pragma __align alignas decltype throw".split()
)
_NO_NAME = _CLASS | _TYPES | _IN_DECLARATOR | _BESIDE | frozenset(
    "explicit extern friend inline mutable operator private protected public register sizeof static template this typedef using "
    "virtual __alignof __extension__ __forceinline __inline _inline".split()
)  # fmt: skip


def defined_macros(files: Iterable[str], flags: Sequence[str] = ()) -> frozenset[str]:
    """The macros that any of these files or the compiler's flags define. One without arguments can stand for the
    name of one that has some. Left out are those that are only ever words of a type, as in `#define REAL float`,
    and the kit's own words where the project gives them the kit's meaning."""
    found = [(name, own) for text in files for _, name, own in definitions(code_of(text))]
    found += [(name, own) for name, given in flag_macros(flags).items() for own in given if own]
    return frozenset(name for name, macro in found if not _is_type(macro) and not _is_as_in_kit(name, macro))


def _is_type(macro: Macro) -> bool:
    is_plain = macro.parameters is None and _TYPES.union(("const", "volatile")).issuperset(macro.body)
    return is_plain and not _TYPES.isdisjoint(macro.body)


def _is_as_in_kit(name: str, macro: Macro) -> bool:
    """Whether what a macro with the name of `DEFINE_GUID` declares is what it is given, and nothing else."""
    if _KIT_WORDS.get(name) is None or not macro.parameters:
        return False
    return declared_names(" ".join(macro.body).replace("##", " ")) == {macro.parameters[0]}


def replaceable(code: str) -> Iterator[tuple[int, frozenset[str]]]:
    """(line, the names that it declares) of each definition that any other may replace."""
    for found in ANY_COPY.finditer(code):
        yield line_of(code, found.start()), _around(code, found.start(), _statement_end(code, found.end()) + 1)


def _around(code: str, start: int, end: int, macros: Container[str] = ()) -> frozenset[str]:
    """The names that a statement declares behind the specifier from `start` to `end`."""
    begin = max(code.rfind(mark, 0, start) for mark in ";{}") + 1
    return declared_names(code[end : _statement_end(code, end)], code[begin:start], macros)


def declared_names(code: str, before: str = "", macros: Container[str] = ()) -> frozenset[str]:
    """`g_n` and `g_fn` of `int (g_n) = 0, (*g_fn)(int count) = 0`: only what is declared, and neither a type nor
    a name in a value, as in `struct g_type* (*g_fn)(int)` and `const int k_size(sizeof(g_type))`. `before` is
    what the same statement has in front, maybe its type, and `macros` are those of the project. "" stands for a
    name that is missing or not certain, so that no line of a header can say it."""
    words, found, at = words_of(code), set(), 0
    in_front = words_of(before)
    has_type, is_sure = _has_type(in_front), _has_type(in_front, macros)
    while at <= len(words):
        name, at = _declared(words, at, has_type, is_sure, macros)
        found.add(name)
        while at < len(words) and words[at].text != ",":  # the value behind a `=`
            if words[at].text == "<":
                at = _behind_arguments(words, at)
            else:
                at = closing(words, at) + 1 if words[at].text in ("(", "[", "{") else at + 1
        has_type, is_sure, at = True, True, at + 1
    return frozenset(found)


def _behind_arguments(words: Sequence[Word], at: int) -> int:
    """What follows the `<...>` of a template at `at`, or the `<` that is only a sign. Between the signs of
    `one < 1, two = 2 > (3)` another variable gets its value, which no argument of a template does."""
    end = angle(words, at, len(words))
    if not at or not NAME.fullmatch(words[at - 1].text) or words[at - 1].text in _NO_NAME:
        return at + 1
    inside = at + 1
    while inside < end - 1:
        if words[inside].text == "=":
            return at + 1
        inside = closing(words, inside) + 1 if words[inside].text in ("(", "[") else inside + 1
    return end


def _has_type(words: Sequence[Word], macros: Container[str] = ()) -> bool:
    """Whether there is a type, or a name that can be one and is none of `macros`."""
    at = 0
    while at < len(words):
        text, is_called = words[at].text, at + 1 < len(words) and words[at + 1].text == "("
        if is_called and NAME.fullmatch(text):  # `__declspec(...)`, or a macro
            at = closing(words, at + 1)
        elif text == "(":  # what the result of a macro is given
            at = closing(words, at)
        elif text in _CLASS | _TYPES or NAME.fullmatch(text) and text not in _NO_NAME and text not in macros and text not in _KIT_WORDS:
            return True
        at += 1
    return False


def _declared(
    words: Sequence[Word], at: int, has_type: bool, is_sure: bool, macros: Container[str]
) -> tuple[str, int]:
    """The name in the declarator that begins at `at`, with the type in front of it unless `has_type`, and
    where it ends. The first name is the type if there is none yet. Parentheses behind a name of a variable
    hold its value or parameters, and else they are around the name. A word that a header has behind
    parentheses shows that these were a macro's. What a known macro is given is no name either, and nobody
    knows whether what it stands for has a type, or is one more macro as in `ID(MAKE_VAR)(g_n)`. So only
    behind a type that no macro gives, which is what `is_sure` says, can parentheses be around the name."""
    name = first = ""
    is_open = False  # whether a macro was there, so that `one (two)` can be a type and a name, or a name and its value
    while at < len(words) and (text := words[at].text) not in (",", "="):
        if text in _BESIDE and at + 1 < len(words) and words[at + 1].text == "(":
            end = closing(words, at + 1) + 1
            has_type |= text == "decltype"
            is_sure |= text == "decltype" and not _has_macro(words, at, end, macros)
            at = end
        elif text == "(":
            end = closing(words, at)
            if at and words[at - 1].text in macros and name in ("", words[at - 1].text):
                has_type, is_sure, is_open = has_type and bool(name), False, True
                name = first = ""
            elif not name and (is_open and first or not is_sure):
                return "", _next_variable(words, at)
            else:
                name = name or _in_parentheses(words, at + 1, end, macros) or first
            at = end + 1
        elif text in ("[", "{"):
            at = closing(words, at) + 1
        elif text == "<":
            at = angle(words, at, len(words))
        elif text in _CLASS:
            end = _behind_class(words, at + 1)
            has_type, is_sure, at = True, is_sure or not _has_macro(words, at, end, macros), end
            first = ""  # that was no type yet, so it was a macro as in `API struct Node (k_node)`
        elif NAME.fullmatch(text) and text not in _NO_NAME:
            own, end = _path(words, at)
            if own and has_type:
                name = own
            elif own:
                has_type, first, is_sure = True, own, not _has_macro(words, at, end, macros)
            at = end
        else:
            if text in _TYPES:
                has_type, is_sure, first = True, True, ""
            at += 1
    return name or first, at


def _has_macro(words: Sequence[Word], at: int, end: int, macros: Container[str]) -> bool:
    return any(word.text in macros for word in words[at:end])


def _next_variable(words: Sequence[Word], at: int) -> int:
    while at < len(words) and words[at].text not in (",", "="):
        at = closing(words, at) + 1 if words[at].text in ("(", "[", "{") else at + 1
    return at


def _path(words: Sequence[Word], at: int) -> tuple[str, int]:
    """`c` of `a::b<int>::c`, and "" for the class of `a::*c`, with what follows it."""
    while True:
        name, at = words[at].text, at + 1
        if at < len(words) and words[at].text == "<":
            at = angle(words, at, len(words))
        if at + 1 >= len(words) or words[at].text != "::":
            return name, at
        if not NAME.fullmatch(words[at + 1].text):
            return "", at + 1
        at += 1


def _behind_class(words: Sequence[Word], at: int) -> int:
    """What follows the name of a class, or its body."""
    while at + 1 < len(words) and words[at].text in _BESIDE and words[at + 1].text == "(":
        at = closing(words, at + 1) + 1
    if at < len(words) and NAME.fullmatch(words[at].text):
        at = _path(words, at)[1]
    if at < len(words) and words[at].text == ":":
        while at < len(words) and words[at].text != "{":
            at += 1
    return at


def _in_parentheses(words: Sequence[Word], at: int, end: int, macros: Container[str]) -> str:
    """`g_fn` of `(* const g_fn[2])` and of `(*(*g_fn)(int))`, "" where that is no declarator: `(sizeof(g_n))`."""
    name = ""
    while at < end:
        text = words[at].text
        if text in _BESIDE and words[at + 1].text == "(" or name and text in ("(", "["):
            at = closing(words, at + (text in _BESIDE)) + 1
        elif text == "(":
            close = closing(words, at)
            name, at = _in_parentheses(words, at + 1, close, macros), close + 1
            if not name:
                return ""
        elif text in _IN_DECLARATOR or not name and text in ("*", "&", "::"):
            at += 1
        elif not name and NAME.fullmatch(text) and text not in _NO_NAME:
            begin = at
            name, at = _path(words, at)
            if _has_macro(words, begin, at, macros):
                return ""
        else:
            return ""
    return name


def _statement_end(code: str, at: int) -> int:
    """The next `;`, or the bracket that closes one from before `at`."""
    depth = 0
    for mark in re.compile(r"[(){};]").finditer(code, at):
        depth += (mark[0] in "({") - (mark[0] in ")}")
        if depth < 0 or mark[0] == ";" and not depth:
            return mark.start()
    return len(code)


def said_replaceable(code: str, macros: Container[str] = ()) -> dict[int, list[frozenset[str]]]:
    """For each line of a header as it is written, the names of each such definition that begins there. `macros`
    are the names of those that the project defines, wherever it does."""
    said: dict[int, list[frozenset[str]]] = {}
    for found in (*ANY_COPY.finditer(code), *_KIT_WORD.finditer(code)):
        if found[0] not in _KIT_WORDS:
            names = _around(code, found.start(), _statement_end(code, found.end()) + 1, macros)
        elif (before := _KIT_WORDS[found[0]]) is None:
            names = _around(code, found.start(), found.end(), macros)
        else:
            given = _ARGUMENT.match(code, found.end()) if found[0] not in macros else None
            names = frozenset({before + given[1]} if given else ())
        said.setdefault(line_of(code, found.start()), []).append(names)
    return said


def not_said(made: Iterable[frozenset[str]], said: Sequence[frozenset[str]]) -> int:
    """How many of the definitions that a line gives, by the names that they declare, it does not say. Each
    that it says stands for one, and only for one whose names it has. A name that is not certain is never one."""
    left, missing = sorted((own - {""} for own in said), key=len), 0
    for names in made:
        fitting = next((own for own in left if names <= own), None)
        if fitting is None:
            missing += 1
        else:
            left.remove(fitting)
    return missing
