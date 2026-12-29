"""What the source of one function may hold, whoever wrote it: a worker, a starter or a host tool.

A match has to come from C++. Inline assembler, bytes put into the code, and pragmas that turn the
optimizer off, move code and data or speak to the linker can make any function match, so they are
refused, however they are written. Headers are not judged here: they may hold such things, and their
pragmas are the business of `c_phases.SAFE_PRAGMAS`.

This reads the text. What macros make of it is asked of the compiler in `worker_expansion`.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from core.cxx.c_phases import (
    _BLANK,
    _SHARP,
    code_readings,
    control_byte,
    included_names,
    lone_return,
    pragma_words,
    unshifted,
)
from core.codec import Record
from core.schema import PAD_NAME
from core.worker.windows_names import names_stream, usual_path

# They change how the text is read or what is warned of, but not the code of a function.
# `intrinsic` and `function` change codegen; layout pragmas are excluded under strict_pragmas.
PLAIN_PRAGMAS = frozenset(
    "once pack warning message region endregion vtordisp pointers_to_members push_macro pop_macro "
    "component deprecated".split()
)
STRICT_CPP_BANNED_PRAGMAS = frozenset(
    "intrinsic function pack vtordisp pointers_to_members".split()
)
# CodeWarrior's, which the original source may have had. Only for a function that was allowed them.
TUNING_PRAGMAS = frozenset(
    "push pop unused peephole schedule scheduling dont_inline opt_propagation".split()
)
_ASM = re.compile(r"\b(?:asm|_asm|__asm|__asm__|_emit|__emit|__emit__)\b")
_INSIDE = r"\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*?"
_NAKED = re.compile(rf"\b(?:__declspec|_declspec|__attribute__|__attribute){_INSIDE}\b_*naked_*\b")
_PLACED = re.compile(
    rf"\b(?:__declspec|_declspec|__attribute__|__attribute){_INSIDE}"
    r"\b_*(?:allocate|code_seg|section|alias|ifunc|constructor|destructor)_*\b"
)
# Also behind something else on its line, as what `/E` writes of it may begin another line.
_LINE = re.compile(
    rf"(?:^{_BLANK}*{_SHARP}{_BLANK}*(?:line\b|\d)|{_SHARP}{_BLANK}*line{_BLANK}*\d)[^\n]*", re.MULTILINE
)
# `unit_lines` asks the compiler for its numbers by `__LINE__`, which these take without a word.
_PLACE_MACRO = re.compile(
    rf"^{_BLANK}*{_SHARP}{_BLANK}*(?:define|undef)\b{_BLANK}*(__(?:LINE|FILE)__)\b[^\n]*", re.MULTILINE
)
_JOINT = re.compile(rb"(?:\\|\?\?/)[ \t\v\f]*(?=\r?\n)")
_MARK = re.compile(r'^[ \t]*#line \d+ "[^"\r\n]*"', re.MULTILINE)  # as `/E` writes one itself
_PLAIN_LINE = re.compile(rf'{_BLANK}*{_SHARP}{_BLANK}*(?:line{_BLANK}+)?\d+(?:{_BLANK}+"([^"]*)")?{_BLANK}*')
_DIRECTIVE = re.compile(rf"^{_BLANK}*{_SHARP}{_BLANK}*(include|define)\b([^\n]*)", re.MULTILINE)
# What stands in the folder of a compile and is not sealed: the source itself, and what is written.
_OF_THE_COMPILE = frozenset("work.cpp work.obj compiler.log opened.i opened.log".split())
_COMPILER_NAME = re.compile(r"\w*\$\w*")
# No value, or a number: `#define Next Callee2` gives a header's function another name.
_SIMPLE_MACRO = re.compile(rf"{_BLANK}*\w+(?:{_BLANK}+\(?-?\d\w*\)?)?{_BLANK}*")


@dataclass(frozen=True)
class SourcePolicy(Record):
    """What was explicitly allowed for one function, because its original is known to have had it.
    `allow_tu_local_inline` lets the source define helpers that no other file can see, as long as
    the compiler puts them into the function and none is left in the object."""

    allow_asm: bool = False
    allow_tuning: bool = False
    allow_tu_local_inline: bool = False
    strict_pragmas: bool = False
    review_lint: bool = False

    @property
    def stamp(self) -> str:
        """Part of the verdict's key where something is allowed: a PASS under a loose policy is
        none under a strict one."""
        allowed = [name for name, value in self.to_json().items() if value]
        return f" policy {' '.join(allowed)}" if allowed else ""

    def allows_pragma(self, word: str) -> bool:
        if self.strict_pragmas and word in STRICT_CPP_BANNED_PRAGMAS:
            return False
        return word in PLAIN_PRAGMAS or self.allow_tuning and word in TUNING_PRAGMAS


STRICT = SourcePolicy()


def _objections(code: str, policy: SourcePolicy) -> Iterator[str]:
    if not policy.allow_asm:
        for found in _ASM.finditer(code):
            yield f"inline assembler: {found[0]}"
        for _ in _NAKED.finditer(code):
            yield "a naked function"
    for found in _PLACED.finditer(code):
        yield f"code or data in a section of its own choice: {found[0][:80]}"
    for found in _COMPILER_NAME.finditer(code):
        yield f"a name with `$`, as only compilers give: {found[0]}"
    for word in pragma_words(code):
        if not policy.allows_pragma(word):
            enabled = " (it was not enabled for this function)" if word in TUNING_PRAGMAS else ""
            yield f"#pragma {word or '...'}{enabled}"
    for _ in range(code.count(PAD_NAME)):
        yield f"padding declarations {PAD_NAME}*, which stand for real ones that are missing"


def expanded_refusal(data: bytes, policy: SourcePolicy = STRICT) -> str | None:
    """Why text that a preprocessor wrote may not be compiled, or None."""
    return next((why for code in code_readings(data) for why in _objections(code, policy)), None)


# --- where a text says that it comes from --------------------------------------------------------


def _place_marks(data: bytes) -> Counter[tuple[str, str]]:
    """(what it is, its text) of whatever changes the file or the line that text seems to be of, with
    the most times that a reading has it. `/E` may keep the end of a joined line, so what stands
    behind one is also read as a line of its own."""
    readings = code_readings(data, keeps_literals=True)
    if b"line" in data and _JOINT.search(data):
        readings |= code_readings(_JOINT.sub(b"", data), keeps_literals=True)
    rows = [[("a `#line`", one[0]) for one in _MARK.finditer(data.decode("latin-1"))]]
    for code in readings:
        lines = [("a `#line`", one[0]) for one in _LINE.finditer(code)]
        macros = [(f"another meaning of `{one[1]}`", one[0]) for one in _PLACE_MACRO.finditer(code)]
        rows.append(lines + macros)
    found: Counter[tuple[str, str]] = Counter()
    for row in rows:
        found |= Counter((what, " ".join(unshifted(text).split())) for what, text in row)
    return found


def place_refusal(data: bytes, before: bytes | None = None) -> str | None:
    """Why it can't be told where the text of a source comes from, or None. What the unit had
    `before` may stay, if it plainly names a line."""
    if why := lone_return(data) or lone_return(before or b""):
        return why
    old = Counter() if before is None else _place_marks(before)
    for what, text in _place_marks(data) - old:
        return f"{what}, which hides where text comes from: {text[:80]}"
    if any(what == "a `#line`" and not _PLAIN_LINE.fullmatch(text) for what, text in old):
        return "a `#line` whose file only a macro tells"
    return None


def named_places(data: bytes) -> set[str]:
    """The files that the `#line`s of a source name."""
    found = (_PLAIN_LINE.fullmatch(text) for what, text in _place_marks(data) if what == "a `#line`")
    return {one[1] for one in found if one and one[1]}


# --- the source ----------------------------------------------------------------------------------


def _faults(data: bytes, policy: SourcePolicy) -> Iterator[Counter[str]]:
    """All that a source may not hold, but for what `place_refusal` tells: in parts, or by reading."""
    if why := control_byte(data):
        yield Counter([why])
    yield Counter(
        f"it includes itself, or a file that is no header: {name[:80]!r}" for name in included_names(data)
        if names_stream(name) or usual_path(name) in _OF_THE_COMPILE
    )  # fmt: skip
    for code in code_readings(data):
        found, changed = [], []
        for directive in _DIRECTIVE.finditer(code):
            if directive[1] == "include" and changed:
                found += [f"a macro that a header may be read with: {one.strip()[:80]}" for one in changed]
                changed = []
            if directive[1] == "define" and not _SIMPLE_MACRO.fullmatch(directive[2]):
                changed.append(directive[2])
        yield Counter([*found, *_objections(code, policy)])


def policy_refusal(data: bytes, policy: SourcePolicy = STRICT) -> str | None:
    """Why a source may not be compiled, or None."""
    return place_refusal(data) or next((why for found in _faults(data, policy) for why in found), None)


def added_refusal(data: bytes, before: bytes, policy: SourcePolicy = STRICT) -> str | None:
    """The same of a whole unit, for what it did not have `before`: a project's own source may hold
    what nobody may add."""
    if why := place_refusal(data, before):
        return why
    old: Counter[str] = Counter()
    for found in _faults(before, policy):
        old |= found
    return next((why for found in _faults(data, policy) for why in found - old), None)
