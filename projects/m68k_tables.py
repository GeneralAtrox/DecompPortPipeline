"""How many bytes of data the lists of values in a Mega Drive routine's C hold, whatever they are part of.

A list is counted by its values and by the type that is declared for them. Of a type with members of
several sizes the smallest counts, and of one that is not known a byte: the compiled object tells the
rest, in `m68k_object`. The text that is read here has no macros left.
"""
from __future__ import annotations

import re
from typing import Iterator, Mapping

from modes.lint_text import closing, words_of
from projects.m68k_words import end_of_declaration, openers_of

_SCALARS = {
    "u8": 1, "s8": 1, "char": 1, "u16": 2, "s16": 2, "short": 2, "u64": 8, "s64": 8, "u32": 4, "s32": 4, "int": 4,
    "long": 4, "signed": 4, "unsigned": 4, "enum": 4,
}  # fmt: skip
_AGGREGATES = ("struct", "union")
_BESIDE = frozenset("static const volatile register extern auto inline restrict typedef struct union".split())
_NAME = re.compile(r"[A-Za-z_]\w*")
Types = Mapping[str, list[str]]  # what each name of a type stands for


def _known(texts: list[str]) -> dict[str, list[str]]:
    """What stands behind the names of types that the text defines."""
    found: dict[str, list[str]] = {}
    words = words_of(" ".join(texts))
    for at, text in enumerate(texts):
        if text in _AGGREGATES and texts[at + 2 : at + 3] == ["{"]:
            found[texts[at + 1]] = texts[at + 3 : closing(words, at + 2)]
        elif text == "typedef":
            held = texts[at + 1 : end_of_declaration(words, at)]
            names = [one for one in _outside(held) if _NAME.fullmatch(one)]
            if len(names) > 1 or names and "{" in held:
                found[names[-1]] = held[: len(held) - 1 - held[::-1].index(names[-1])]
    return found


def _outside(texts: list[str]) -> list[str]:
    """The words that stand in no bracket."""
    kept, depth = [], 0
    for text in texts:
        depth -= text in (")", "]", "}")
        if not depth and text not in (")", "]", "}", "(", "[", "{"):
            kept.append(text)
        depth += text in ("(", "[", "{")
    return kept


def _size(texts: list[str], known: Types, seen: frozenset[str] = frozenset()) -> int:
    """The bytes of the smallest value that a type of these words is made of."""
    if "enum" in texts[:3]:
        return _SCALARS["enum"]
    sizes = []
    for text in texts:
        if text in _SCALARS:
            sizes.append(_SCALARS[text])
        elif text in known and text not in seen:
            sizes.append(_size(known[text], known, seen | {text}))
    return min(sizes, default=1)


def _declared_type(texts: list[str], openers: Mapping[int, int], at: int) -> list[str]:
    """The words of the type in a declaration whose `=` is at `at`: all that stands before its first name,
    in whatever order."""
    kept: list[str] = []
    at -= 1
    while at >= 0 and texts[at] not in (";", "{", "(", ":"):
        if texts[at] not in (")", "]", "}"):
            kept.append(texts[at])
            at -= 1
            continue
        first = openers.get(at, 0)
        if texts[at] == "}":
            tag = next((back for back in (1, 2) if first >= back and texts[first - back] in _AGGREGATES), 0)
            if not tag and texts[first - 1] != "=":
                break  # the end of a block or of a function
            if tag:
                kept += [one for one in reversed(texts[first + 1 : at]) if one != ","]
        at = first - 1
    words = kept[::-1]
    head = words[: next((place for place, word in enumerate(words) if word in (",", "=")), len(words))]
    named = [one for one in head if one not in _BESIDE and one != "*"]
    return named[:-1]


def _count(texts: list[str]) -> int:
    """The values between the braces of a list, also those in lists of its own."""
    count, depth, is_value = 0, 0, False
    for text in texts:
        depth += (text in ("(", "[")) - (text in (")", "]"))
        if text == "," and not depth:
            count, is_value = count + is_value, False
        elif text not in ("{", "}"):
            is_value = True
    return count + is_value


def lists(code: str) -> Iterator[tuple[int, int]]:
    """The offset and the bytes of each list of values: of a declaration's, and of a literal such as
    `(u16[]){1, 2}`."""
    words = words_of(code)
    texts, openers = [word.text for word in words], openers_of(words)
    known = None
    for at, word in enumerate(words):
        if word.text != "{" or not at:
            continue
        if texts[at - 1] == "=":
            types = _declared_type(texts, openers, at - 1)
        elif texts[at - 1] == ")" and _is_literal(texts, openers.get(at - 1, 0)):
            types = texts[openers[at - 1] + 1 : at - 1]
        else:
            continue
        known = _known(texts) if known is None else known
        yield word.start, _count(texts[at + 1 : closing(words, at)]) * _size(types, known)


def _is_literal(texts: list[str], first: int) -> bool:
    """Whether the parenthesis at `first`, with a brace behind it, is no function's and no condition's."""
    return first > 0 and (texts[first - 1] in ("return", "sizeof") or not _NAME.fullmatch(texts[first - 1]))
