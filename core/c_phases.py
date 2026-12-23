"""Read C and C++ text as a compiler does before it looks for directives: trigraphs, joined lines,
comments. Compilers differ in some of that, so a text has several readings; what must not be in it
must be in none of them."""
from __future__ import annotations

import codecs
import re
from collections.abc import Iterator
from dataclasses import dataclass

_TRIGRAPH = re.compile(r"\?\?([=/'()!<>-])")
_MEANT = dict(zip("=/'()!<>-", "#\\^[]|{}~"))
_JOINED = re.compile(r"\\\n")
_JOINED_LOOSELY = re.compile(r"\\[ \t\v\f]*\n")  # GCC allows blanks behind the backslash
_QUOTED = r'"(?:\\.|[^"\\\n])*"' + r"|'(?:\\.|[^'\\\n])*'"
_COMMENT = r"//[^\n]*|/\*.*?\*/"
_RAW_STRING = r'R"([^()\\\s]{0,16})\(.*?\)\1"'
_OPEN_QUOTE = r"[\"'][^\n]*"  # one that nothing closes, to the end of its line
_LEXERS = tuple(
    re.compile("|".join(parts), re.DOTALL)
    for parts in (
        (_COMMENT, _QUOTED),
        (_COMMENT, _QUOTED, _OPEN_QUOTE),
        (_RAW_STRING, _COMMENT, _QUOTED),
    )
)
_BLANK = r"[\0-\t\v-\x20]"  # a compiler skips more than blanks and tabs; not the end of a line
_SHARP = r"(?:#|%:)"
_READS = r"(include\w*|import|using|embed)\b"
_ANY = re.compile(rf"{_SHARP}(?:[\0-\x20]|/\*.*?\*/)*{_READS}", re.DOTALL)
_HARMLESS = re.compile(r"[ \t]*(?:\"(?![A-Za-z]:|[\\/])[^\"\n]*\"|<(?![A-Za-z]:|[\\/])[^>\n]*>)")
_DIRECTIVE = re.compile(rf"^{_BLANK}*{_SHARP}{_BLANK}*{_READS}([^\n]*)", re.MULTILINE)
_LITERAL = r"(\"[^\"\n]+\"|<[^>\n]+>)"
_NAMED = re.compile(rf"{_BLANK}*{_LITERAL}")
_ALIAS = re.compile(
    rf"^{_BLANK}*{_SHARP}{_BLANK}*pragma{_BLANK}+include_alias{_BLANK}*\({_BLANK}*{_LITERAL}"
    rf"{_BLANK}*,{_BLANK}*{_LITERAL}{_BLANK}*\)",
    re.MULTILINE,
)


@dataclass(frozen=True)
class Reading:
    """A directive that makes the compiler read another file. `name` is None where the text does
    not say which, as in `#include MACRO`."""

    directive: str
    name: str | None
    is_quoted: bool = False  # `"name"`, which is looked for beside the including file first


def replace_trigraphs(text: str) -> str:
    return _TRIGRAPH.sub(lambda match: _MEANT[match[1]], text)


def without_comments(text: str, lexer: re.Pattern[str] = _LEXERS[0]) -> str:
    return lexer.sub(lambda m: " " if m[0].startswith(("//", "/*")) else m[0], text)


def plain_text(text: str) -> str:
    """A text without trigraphs, joined lines and comments."""
    text = replace_trigraphs(text.replace("\r\n", "\n"))
    return without_comments(_JOINED_LOOSELY.sub("", text))


def _decoded(data: bytes) -> str:
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", "replace").lstrip("\ufeff")
    return data.removeprefix(codecs.BOM_UTF8).decode("latin-1")


def _joined_readings(text: str) -> set[str]:
    """With and without trigraphs, and with the lines joined in either way."""
    text = text.replace("\r\n", "\n")
    texts = {text, text.replace("\r", "\n")} if "\r" in text else {text}
    if "??" in text:
        texts |= set(map(replace_trigraphs, texts))
    if "\\" not in text and "??/" not in text:
        return texts
    return {pattern.sub("", one) for one in texts for pattern in (_JOINED, _JOINED_LOOSELY)}


def _is_harmless(text: str) -> bool:
    """Whether each include names a file by a plain relative path, commented out or not. That is
    quick to see, and true for nearly every header."""
    if "include_alias" in text:
        return False
    for match in _ANY.finditer(text):
        named = _HARMLESS.match(text, match.end())
        if not match[1].startswith("include") or not named or ".." in named[0]:
            return False
    return True


def risky_readings(data: bytes) -> tuple[Reading, ...]:
    """What a source or a header may read by a full path, by `..`, or without saying what."""
    found: dict[Reading, None] = {}
    for text in _joined_readings(_decoded(data)):
        if not _is_harmless(text):
            for lexer in _LEXERS:
                found |= dict.fromkeys(_readings(without_comments(text, lexer)))
    return tuple(found)


def _readings(code: str) -> Iterator[Reading]:
    for match in _DIRECTIVE.finditer(code):
        named = _NAMED.match(match[2])
        if not named or not match[1].startswith("include"):  # a type library, an assembly
            yield Reading(f"#{match[1]}{match[2]}".strip(), None)
        elif is_risky(name := named[1][1:-1].strip()):
            yield Reading(f"#{match[1]} {named[1]}", name, named[1][0] == '"')
    aliases = list(_ALIAS.finditer(code))
    for match in aliases:
        if is_risky(name := match[2][1:-1].strip()):
            yield Reading(f"#pragma include_alias to {match[2]}", name)
    if len(re.findall(r"\binclude_alias\b", code)) > len(aliases):
        yield Reading("include_alias", None)


def is_risky(name: str) -> bool:
    return ".." in name or bool(re.match(r"[A-Za-z]:|[\\/]", name))
