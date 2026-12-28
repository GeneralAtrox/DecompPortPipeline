"""Read C and C++ text as a compiler does before it looks for directives: trigraphs, joined lines,
comments. Compilers differ in some of that, so a text has several readings; what must not be in it
must be in none of them. What MSVC itself opens is asked in `header_opened`."""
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
_COMMENT = r"//[^\r\n]*|/\*.*?\*/"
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
# No source needs these, and compilers differ in what they make of them: CodeWarrior skips 4 and 5
# like blanks, and MSVC takes 26 for the end of the file.
_CONTROL = re.compile(rb"[\0-\x08\x0e-\x1f]")
_READS = r"(include\w*|import|using|embed)\b"
_ANY = re.compile(rf"{_SHARP}(?:[\0-\x20]|/\*.*?\*/)*{_READS}", re.DOTALL)
_DIRECTIVE = re.compile(rf"^{_BLANK}*{_SHARP}{_BLANK}*{_READS}([^\n]*)", re.MULTILINE)
_LITERAL = r"(\"[^\"\n]+\"|<[^>\n]+>)"
_NAMED = re.compile(rf"{_BLANK}*{_LITERAL}")
_BLANKS = "".join(map(chr, range(0x21)))
_SHIFTS = {code: 0xE000 + code for code in range(0x100)}  # of a text read as Latin-1
_MEANT_BY = {shifted: code for code, shifted in _SHIFTS.items()}
_SHIFTED = re.compile('"([\ue000-\ue0ff]*)"')
_LONE_RETURN = re.compile(rb"\r(?!\n)")
# Under a double-byte code page, of the host or of `#pragma setlocale`, a high byte takes the `\`
# behind it: it joins no lines and escapes no quote. A macro can write the pragma, so no name shows it.
_TAKEN = re.compile(rb"[\x81-\xfe](?:\\|\?\?/)[ \t]*(?:\r?\n|\")")
# MSVC expands macros in a `#pragma`, so only one that begins with a known word is what it seems, and
# no macro may have the name of such a word. `setlocale` is not one: under a Japanese locale 0x83 0x5C
# is a single character, so MSVC does not join lines where these readings do.
SAFE_PRAGMAS = frozenset(
    "once pack warning comment data_seg code_seg bss_seg const_seg init_seg inline_depth "
    "inline_recursion auto_inline intrinsic function optimize message hdrstop vtordisp component "
    "push_macro pop_macro pointers_to_members runtime_checks check_stack strict_gs_check "
    "section alloc_text deprecated region endregion "
    # Other compilers' pragmas, which headers of MSVC, DirectX and games hold. MSVC skips them.
    "aux clang export force_align map option parameter "
    # CodeWarrior's, in the headers of the GameCube SDK and of its games.
    "peephole optimization_level scheduling dont_inline cplusplus push pop unused opt_propagation "
    "readonly_strings".split()
)
_RESERVED = SAFE_PRAGMAS | {"include_alias"}
_PRAGMA = re.compile(rf"^{_BLANK}*{_SHARP}{_BLANK}*pragma\b{_BLANK}*(\w*)([^\n]*)", re.MULTILINE)
# It takes nothing after the word, so that a second one on the same line is read too.
_PRAGMA_OPERATOR = re.compile(r"\b(?:__pragma|_Pragma)\b(?:\s*\(\s*(?:L?\"\s*)?(\w+))?")
_DEFINE = re.compile(rf"^{_BLANK}*{_SHARP}{_BLANK}*define\b{_BLANK}*(\w+)", re.MULTILINE)
# Any other `#pragma` or `#define` than a plain one that is allowed: quick to look for.
_UNUSUAL = re.compile(
    rf"{_SHARP}(?:[\0-\x20]|/\*.*?\*/)*(?:"
    rf"pragma\b(?![ \t]+(?:{'|'.join(sorted(SAFE_PRAGMAS - {'hdrstop'}))})\b)|"
    rf"define\b(?![ \t]+(?!(?:{'|'.join(sorted(_RESERVED))})\b)[A-Za-z_]))"
    r"|\b(?:__pragma|_Pragma)\b|include_alias",
    re.DOTALL,
)
_ALIAS = re.compile(
    rf"^{_BLANK}*{_SHARP}{_BLANK}*pragma{_BLANK}+include_alias{_BLANK}*\({_BLANK}*{_LITERAL}"
    rf"{_BLANK}*,{_BLANK}*{_LITERAL}{_BLANK}*\)",
    re.MULTILINE,
)


@dataclass(frozen=True)
class Reading:
    """A directive that makes the compiler read another file. `name` is None where the text does
    not say which, as in `#include MACRO`, or whether, as in `#pragma MACRO`."""

    directive: str
    name: str | None
    is_quoted: bool = False  # `"name"`, which is looked for beside the including file first


def replace_trigraphs(text: str) -> str:
    return _TRIGRAPH.sub(lambda match: _MEANT[match[1]], text)


def without_comments(text: str, lexer: re.Pattern[str] = _LEXERS[0]) -> str:
    return lexer.sub(lambda m: " " if m[0].startswith(("//", "/*")) else m[0], text)


def joined_text(text: str) -> str:
    """A text without trigraphs and joined lines."""
    return _JOINED_LOOSELY.sub("", replace_trigraphs(text.replace("\r\n", "\n")))


def plain_text(text: str) -> str:
    """A text without trigraphs, joined lines and comments."""
    return without_comments(joined_text(text))


def shifted(text: str) -> str:
    """The text in characters that no source has, so that no pattern for code finds any in it."""
    return text.translate(_SHIFTS)


def unshifted(text: str) -> str:
    """The text with each literal of `keeps_literals` as it was."""
    return _SHIFTED.sub(lambda found: found[1].translate(_MEANT_BY), text)


def code_readings(data: bytes, *, keeps_literals: bool = False) -> set[str]:
    """Every reading of a text without its comments, and with every literal empty. With
    `keeps_literals` each has its own text `shifted` between the quotes, and is not lost."""

    def blank(match: re.Match[str]) -> str:
        if match[0].startswith(("//", "/*")):
            return " "
        return f'"{shifted(match[0])}"' if keeps_literals else '""'

    texts = _joined_readings(_decoded(data))
    return {lexer.sub(blank, text) for text in texts for lexer in _LEXERS}


def control_byte(data: bytes) -> str | None:
    """What is said of a source with a byte that is no text, or None."""
    found = _CONTROL.search(data)
    return found and f"a control byte {found[0][0]:#04x}, which compilers read in different ways"


def lone_return(data: bytes) -> str | None:
    """What is said of a source with a carriage return that no line feed follows, or None. It ends a
    line for CodeWarrior, a `//` too, and MSVC reads it in ways of its own."""
    is_there = _LONE_RETURN.search(data)
    return "there is a carriage return without a line feed in it" if is_there else None


def pragma_words(code: str) -> Iterator[str]:
    """The first word of every pragma; empty where the text does not say it."""
    for match in _PRAGMA.finditer(code):
        yield match[1]
    for match in _PRAGMA_OPERATOR.finditer(code):
        yield match[1] or ""


def _decoded(data: bytes) -> str:
    return data.removeprefix(codecs.BOM_UTF8).decode("latin-1")


def _joined_readings(text: str) -> set[str]:
    """With and without trigraphs, and with the lines joined in either way."""
    text = text.replace("\r\n", "\n")
    texts = {text, text.replace("\r", "\n")}  # one alone ends a line for CodeWarrior
    if "??" in text:
        texts |= set(map(replace_trigraphs, texts))
    if "\\" not in text and "??/" not in text:
        return texts
    return {pattern.sub("", one) for one in texts for pattern in (_JOINED, _JOINED_LOOSELY)}


def included_names(data: bytes) -> set[str]:
    """What stands between the quotes or the `<>` of every `#include`, in any reading."""
    codes = {without_comments(t, x) for t in _joined_readings(_decoded(data)) for x in _LEXERS}
    named = (_NAMED.match(match[2]) for code in codes for match in _DIRECTIVE.finditer(code))
    return {match[1][1:-1] for match in named if match}


def _is_harmless(text: str) -> bool:
    """Whether each include names a file by a plain relative path, commented out or not. That is
    quick to see, and true for nearly every header."""
    if _UNUSUAL.search(text):
        return False
    for match in _ANY.finditer(text):
        named = _NAMED.match(text, match.end())
        if not match[1].startswith("include") or not named or is_risky(_name(named[1])):
            return False
    return True


def risky_readings(data: bytes) -> tuple[Reading, ...]:
    """What a source or a header may read by a full path, by `..`, or without saying what.

    MSVC skips a zero byte anywhere, and reads a carriage return in ways of its own. No text of a
    project needs either, UTF-16 aside, which the compilers of these games can't read."""
    if b"\0" in data:
        return (Reading("there is a zero byte in it", None),)
    if why := lone_return(data):
        return (Reading(why, None),)
    if _TAKEN.search(data):
        return (Reading("a `\\` in it may be half of a double-byte character", None),)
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
        elif is_risky(name := _name(named[1])):
            yield Reading(f"#{match[1]} {named[1]}", name, named[1][0] == '"')
    aliases = list(_ALIAS.finditer(code))
    for match in aliases:
        if is_risky(name := _name(match[2])):
            yield Reading(f"#pragma include_alias to {match[2]}", name)
    if len(re.findall(r"\binclude_alias\b", code)) > len(aliases):
        yield Reading("include_alias", None)
    for match in _PRAGMA.finditer(code):
        is_file = match[1] == "hdrstop" and "(" in match[2]  # it may name a PCH
        if match[1] not in _RESERVED or is_file:
            yield Reading(match[0].strip(), None)
    for match in _PRAGMA_OPERATOR.finditer(code):
        if match[1] not in SAFE_PRAGMAS:
            yield Reading(code[match.start() :].partition("\n")[0].strip(), None)
    for match in _DEFINE.finditer(code):
        if match[1] in _RESERVED:
            yield Reading(f"it defines {match[1]}, the name of a pragma", None)


def _name(literal: str) -> str:
    """The file that `"name"` or `<name>` means: MSVC skips blanks behind `<`."""
    return literal[1:-1].strip(_BLANKS)


def is_risky(name: str) -> bool:
    return ".." in name or bool(re.match(r"[A-Za-z]:|[\\/]", name))
