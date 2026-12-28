"""What the source of an Xbox 360 function must not have, besides what every source must not.

The kit's own headers, types and vector intrinsics are how games of the time were written, so they
are allowed. An intrinsic whose instructions the original does not have is not: it is a way to ask
for one instruction by name.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import PurePosixPath

from arch.ppc_vmx128 import is_vector
from modes.mode_a.lint_text import Finding, blanked, functions, joined, line_of, views
from modes.mode_a.lint import ANY_COPY_TEXT, HEADERS, LintPolicy, LintReport, lint_source
from projects.x360.hints import HINT, without_hints
from projects.x360.preprocessed import BARRIER, Preprocessed
from projects.x360.reach import TextTooLarge, uses_in, vector_uses
from projects.x360.text import UnreadableText, with_headers, without_loose_joints

DUPLICATE_TYPE, RAW_BYTES = "duplicate_header_type", "raw-bytes"
FORCED, PLACEHOLDER, UNREADABLE = "forced-intrinsic", "placeholder-name", "unreadable-text"

_TYPE = re.compile(r"\b(?:struct|class|union|enum)\s+(?:__declspec\s*\([^;{]*?\)\s*)?([A-Za-z_]\w*)\s*(?::[^;{]*)?\{")
_TYPEDEF = re.compile(r"\btypedef\b[^;{}]*(?:\{[^{}]*\})?[^;{}]*?([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*;")
_MEMORY = r"__(?:lv|stv)\w+|XM(?:Load|Store)\w+"
_ARITHMETIC = r"__v(?!a_|ector|oid|olatile|irtual|alue)[a-z]\w*|XM(?:Vector|Matrix|Quaternion|Plane|Color)\w+"
# What every source must not have, here behind a macro. The third is what a macro of the kit can paste.
_BY_NUMBER = r"__?emit(?:__)?|_?_?asm(?:__)?|__(?:e(?:mi?)?)?"
_ARRAY = re.compile(r"\[[^\]]*\]\s*=\s*\{([^{}]*)\}")
_HEX = re.compile(r"\b0[xX]([0-9a-fA-F]{8})[uUlL]*\b")
_NAMES = re.compile(
    r"\b\w*?(?:(?:fn|sub|loc|lbl|unk|dword|off|flt|byte)_8[0-9A-Fa-f]{7}|field_0x[0-9A-Fa-f]+|param_\d+)\w*\b"
)
_RETURN, _SAVE_LINK, _VIA_COUNTER = 0x4E800020, 0x7D8802A6, 0x4E800420
_PUSH = 0x9421  # stwu r1, -n(r1)
_FOR_NAMES = frozenset(
    {"decompiler-name", "disassembler-name", "address-in-name", "offset-in-name", "unknown-name", "unnamed-field"}
)
_COUNTED = re.compile(r"arg\d+")  # what a macro calls the arguments of one template after the other


def type_names(text: str) -> dict[str, int]:
    """{name: line} of every type that a text defines."""
    code = blanked(joined(text))
    found: dict[str, int] = {}
    for pattern in (_TYPE, _TYPEDEF):
        for match in pattern.finditer(code):
            found.setdefault(match[1], line_of(code, match.start()))
    return found


def _duplicates(text: str, shared: Mapping[str, str]) -> Iterator[Finding]:
    known = {name: path for path, header in shared.items() for name in type_names(header)}
    for name, line in type_names(text).items():
        if name in known:
            yield Finding(DUPLICATE_TYPE, line, f"{name} is already in {known[name]}")


def hidden_code(text: str) -> Iterator[Finding]:
    """An array of numbers that are instructions."""
    code = blanked(joined(text))
    for array in _ARRAY.finditer(code):
        numbers = [int(digits, 16) for digits in _HEX.findall(array[1])]
        if any(n in (_RETURN, _SAVE_LINK, _VIA_COUNTER) or n >> 16 == _PUSH for n in numbers):
            yield Finding(RAW_BYTES, line_of(code, array.start()), "the numbers are PowerPC instructions")


def placeholders(text: str) -> Iterator[Finding]:
    code = blanked(joined(text))
    for match in _NAMES.finditer(code):
        yield Finding(PLACEHOLDER, line_of(code, match.start()), match[0])


def _families(words: Sequence[int]) -> tuple[bool, bool]:
    """Whether code moves vectors to or from memory, and whether it works on them."""
    vectors = [word for word in words if is_vector(word)]
    moves = [w for w in vectors if w >> 26 == 31 or w >> 26 == 4 and not w & 0x30 and w & 0x3 == 3]
    return bool(moves), len(moves) < len(vectors)


def _absent(words: Sequence[int]) -> list[str]:
    """Patterns for the names of what an original with these instructions cannot have."""
    has_moves, has_work = _families(words)
    return [names for names, is_there in ((_MEMORY, has_moves), (_ARITHMETIC, has_work)) if not is_there]


def _intrinsics(
    text: str, path: str, shared: Mapping[str, str], words: Sequence[int], name: str, flags: Sequence[str]
) -> Iterator[Finding]:
    """Vector intrinsics that the original cannot have had. In a function of the source that has
    nothing to do with the one that is judged they are for review: that one may be a vector
    function. Of a header only what the judged one can get counts."""
    wanted = re.compile(rf"\b(?:{'|'.join([*_absent(words), _BY_NUMBER])})\b")
    try:
        for use in vector_uses(text, path, shared, name, wanted, flags):
            where = f"{use.name} in {use.header}" if use.header else use.name
            why = f"{where}: the original has no such instruction"
            yield Finding(FORCED, use.line, why, "ban" if use.is_reached else "review")
    except UnreadableText as error:
        yield Finding(UNREADABLE, error.line, str(error))
    except (TextTooLarge, RecursionError) as error:
        yield Finding(FORCED, 1, f"cannot tell which intrinsics it has: {error}")


def header_bans(
    code: str, name: str, beside: Iterable[str], is_written: Callable[[int, str], bool] = lambda line, word: True
) -> Iterator[Finding]:
    """What a header must not have: the same as a source, but for two things that a project's headers do
    have. One is a selectany, which is judged by the names that it declares. The other is a name for what
    nobody knows yet, in a declaration and not in the code of a function. It has to be written there, which
    `is_written` tells of a word in a line: a macro must not put one together."""
    path = name if PurePosixPath(name).suffix.lower() in HEADERS else f"{name}.h"
    inside = None
    for found in lint_source(code, path, beside=beside).bans:
        if found.rule == "policy" and found.text == ANY_COPY_TEXT:
            continue
        if found.rule in _FOR_NAMES:
            inside = _lines_of_functions(code) if inside is None else inside
            if _COUNTED.fullmatch(found.text) or found.line not in inside and is_written(found.line, found.text):
                continue
        yield found


def _lines_of_functions(text: str) -> set[int]:
    lines: set[int] = set()
    for view in views(blanked(joined(text))):
        for function in functions(view):
            last = function.words[-1].start if function.words else function.offset
            lines.update(range(line_of(view, function.offset), line_of(view, last) + 1))
    return lines


def _in_headers(text: str, path: str, shared: Mapping[str, str]) -> Iterator[Finding]:
    """What the headers must not have that the source includes. The others are no matter of it."""
    others = {own: header for own, header in shared.items() if own != path}
    try:
        files = with_headers(text, path, others).files - {path}
    except (UnreadableText, TextTooLarge):
        return  # that is said where the intrinsics are looked for
    for name in sorted(files):
        for found in header_bans(others[name], name, [text, *(others[own] for own in files if own != name)]):
            yield Finding(found.rule, found.line, f"{name}:{found.line}: {found.text}")


def lint_preprocessed(read: Preprocessed, words: Sequence[int], name: str) -> Iterator[Finding]:
    """What the function called `name` gets from macros, also from those of the kit, and the original
    with these instructions does not have. What no function may have is for `projects.x360.expanded`."""
    barriers = "|".join(sorted(f"{word:08x}" for word in set(words))) or "none"
    wanted = re.compile(rf"\b(?:{'|'.join([*_absent(words), rf'{BARRIER}(?!{barriers})[0-9a-f]+'])})\b")
    whole = read.with_loads or read.whole
    if not wanted.search(whole.code):
        return
    try:
        for use in uses_in(whole, read.path, name, wanted):
            if use.is_reached:
                where = f"{use.name} in {use.header}" if use.header else use.name
                yield Finding(FORCED, use.line, f"a macro gives {where}: the original has no such instruction")
    except (TextTooLarge, RecursionError) as error:
        yield Finding(FORCED, 1, f"cannot tell which intrinsics it has: {error}")


def x360_policy(
    shared: Mapping[str, str], words: Sequence[int], name: str, flags: Sequence[str] = ()
) -> LintPolicy:
    """`shared` are the project's headers, `words` the original function called `name`, and `flags`
    those of the compiler, which can define macros."""

    def check(text: str, path: str) -> Iterable[Finding]:
        others = {own: header for own, header in shared.items() if own != path}
        yield from _duplicates(text, others)
        yield from hidden_code(text)
        yield from placeholders(text)
        yield from _intrinsics(text, path, others, words, name, flags)
        yield from _in_headers(text, path, others)

    return LintPolicy(extra_checks=(check,))


def lint_x360(
    text: str, path: str, shared: Mapping[str, str], words: Sequence[int], name: str = "",
    flags: Sequence[str] = (), may_pause: bool | None = None,
) -> LintReport:  # fmt: skip
    """Judge one source for the function that it is to match. `may_pause` is whether it can have a
    `db16cyc`, for a caller that finds out by itself which function has it."""
    if may_pause or may_pause is None and HINT in words:
        text, shared = without_hints(text, path, shared, flags)
    text = without_loose_joints(text)
    shared = {own: without_loose_joints(header) for own, header in shared.items()}
    return lint_source(text, path, x360_policy(shared, words, name, flags), beside=shared.values())
