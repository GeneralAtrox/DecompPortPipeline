"""What the source of one function may hold, whoever wrote it: a worker, a starter or a host tool.

A match has to come from C++. Inline assembler, bytes put into the code, and pragmas that turn the
optimizer off, move code and data or speak to the linker can make any function match, so they are
refused, however they are written. Headers are not judged here: they may hold such things, and their
pragmas are the business of `c_phases.SAFE_PRAGMAS`.

This reads the text. What macros make of it is asked of the compiler in `worker_expansion`.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from core.c_phases import _BLANK, _SHARP, code_readings, control_byte, included_names, pragma_words
from core.codec import Record
from core.schema import PAD_NAME
from core.windows_names import names_stream, usual_path

# They change how the text is read or what is warned of, but not the code of a function.
PLAIN_PRAGMAS = frozenset(
    "once pack warning message region endregion vtordisp pointers_to_members push_macro pop_macro "
    "component deprecated intrinsic function".split()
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
_LINE = re.compile(rf"^{_BLANK}*{_SHARP}{_BLANK}*(?:line\b|\d)", re.MULTILINE)
# `unit_lines` asks the compiler for its numbers by `__LINE__`, which these take without a word.
_PLACE_MACRO = re.compile(
    rf"^{_BLANK}*{_SHARP}{_BLANK}*(?:define|undef)\b{_BLANK}*(__(?:LINE|FILE)__)\b", re.MULTILINE
)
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

    @property
    def stamp(self) -> str:
        """Part of the verdict's key where something is allowed: a PASS under a loose policy is
        none under a strict one."""
        allowed = [name for name, value in self.to_json().items() if value]
        return f" policy {' '.join(allowed)}" if allowed else ""

    def allows_pragma(self, word: str) -> bool:
        return word in PLAIN_PRAGMAS or self.allow_tuning and word in TUNING_PRAGMAS


STRICT = SourcePolicy()


def _objections(code: str, policy: SourcePolicy) -> Iterator[str]:
    if not policy.allow_asm:
        if found := _ASM.search(code):
            yield f"inline assembler: {found[0]}"
        if _NAKED.search(code):
            yield "a naked function"
    if found := _PLACED.search(code):
        yield f"code or data in a section of its own choice: {found[0][:80]}"
    if found := _COMPILER_NAME.search(code):
        yield f"a name with `$`, as only compilers give: {found[0]}"
    for word in pragma_words(code):
        if not policy.allows_pragma(word):
            enabled = " (it was not enabled for this function)" if word in TUNING_PRAGMAS else ""
            yield f"#pragma {word or '...'}{enabled}"
    if PAD_NAME in code:
        yield f"padding declarations {PAD_NAME}*, which stand for real ones that are missing"


def expanded_refusal(data: bytes, policy: SourcePolicy = STRICT) -> str | None:
    """Why text that a preprocessor wrote may not be compiled, or None."""
    return next((why for code in code_readings(data) for why in _objections(code, policy)), None)


def policy_refusal(data: bytes, policy: SourcePolicy = STRICT) -> str | None:
    """Why a source may not be compiled, or None."""
    if why := control_byte(data):
        return why
    for name in included_names(data):
        if names_stream(name) or usual_path(name) in _OF_THE_COMPILE:
            return f"it includes itself, or a file that is no header: {name[:80]!r}"
    for code in code_readings(data):
        if _LINE.search(code):
            return "a `#line`, which hides where text comes from"
        if found := _PLACE_MACRO.search(code):
            return f"another meaning of `{found[1]}`, which hides where text comes from"
        changed = None
        for directive in _DIRECTIVE.finditer(code):
            if directive[1] == "include" and changed:
                return f"a macro that a header may be read with: {changed.strip()[:80]}"
            if directive[1] == "define" and not _SIMPLE_MACRO.fullmatch(directive[2]):
                changed = directive[2]
        for why in _objections(code, policy):
            return why
    return None
