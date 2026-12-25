"""What the source of an Xbox 360 function must not have, besides what every source must not.

The kit's own headers, types and vector intrinsics are how games of the time were written, so they
are allowed. An intrinsic whose instructions the original does not have is not: it is a way to ask
for one instruction by name.
"""
from __future__ import annotations

import re
from typing import Iterable, Iterator, Mapping, Sequence

from arch.ppc_vmx128 import is_vector
from modes.lint_text import Finding, Function, blanked, functions, joined, line_of, views
from modes.mode_a_lint import LintPolicy, LintReport, lint_source

DUPLICATE_TYPE, RAW_BYTES = "duplicate_header_type", "raw-bytes"
FORCED, PLACEHOLDER = "forced-intrinsic", "placeholder-name"

_TYPE = re.compile(r"\b(?:struct|class|union|enum)\s+(?:__declspec\s*\([^;{]*?\)\s*)?([A-Za-z_]\w*)\s*(?::[^;{]*)?\{")
_TYPEDEF = re.compile(r"\btypedef\b[^;{}]*(?:\{[^{}]*\})?[^;{}]*?([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*;")
_MEMORY = re.compile(r"\b(__(?:lv|stv)\w+|XMLoad\w+|XMStore\w+)\s*\(")
_ARITHMETIC = re.compile(r"\b(__v(?!ector)[a-z]\w*|XM(?:Vector|Matrix|Quaternion|Plane|Color)\w+)\s*\(")
_ARRAY = re.compile(r"\[[^\]]*\]\s*=\s*\{([^{}]*)\}")
_HEX = re.compile(r"\b0[xX]([0-9a-fA-F]{8})[uUlL]*\b")
_NAMES = re.compile(
    r"\b\w*?(?:(?:fn|sub|loc|lbl|unk|dword|off|flt|byte)_8[0-9A-Fa-f]{7}|field_0x[0-9A-Fa-f]+|param_\d+)\w*\b"
)
_LOCAL = re.compile(r"\b(?:static|_*(?:force)?inline)\b")
_MACRO = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(.*)$", re.M)
_WORD = re.compile(r"[A-Za-z_]\w*")
_RETURN, _SAVE_LINK, _VIA_COUNTER = 0x4E800020, 0x7D8802A6, 0x4E800420
_PUSH = 0x9421  # stwu r1, -n(r1)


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


def _hidden_code(text: str) -> Iterator[Finding]:
    """An array of numbers that are instructions."""
    code = blanked(joined(text))
    for array in _ARRAY.finditer(code):
        numbers = [int(digits, 16) for digits in _HEX.findall(array[1])]
        if any(n in (_RETURN, _SAVE_LINK, _VIA_COUNTER) or n >> 16 == _PUSH for n in numbers):
            yield Finding(RAW_BYTES, line_of(code, array.start()), "the numbers are PowerPC instructions")


def _placeholders(text: str) -> Iterator[Finding]:
    code = blanked(joined(text))
    for match in _NAMES.finditer(code):
        yield Finding(PLACEHOLDER, line_of(code, match.start()), match[0])


def _families(words: Sequence[int]) -> tuple[bool, bool]:
    """Whether code moves vectors to or from memory, and whether it works on them."""
    vectors = [word for word in words if is_vector(word)]
    moves = [w for w in vectors if w >> 26 == 31 or w >> 26 == 4 and not w & 0x30 and w & 0x3 == 3]
    return bool(moves), len(moves) < len(vectors)


def _simple_name(name: str) -> str:
    """`Get` of `?Get@Abode@@QAAHXZ`."""
    return name.removeprefix("?").split("@")[0]


def _last_part(name: str) -> str:
    """`Get` of `Abode::Get`."""
    return name.rsplit("::", 1)[-1]


def _is_local(view: str, function: Function) -> bool:
    """Whether a function is only for this file, so that its code can end up in another one."""
    opening = max(view.rfind(mark, 0, function.offset) for mark in ";{}") + 1
    return bool(_LOCAL.search(view, opening, function.offset))


def _own_parts(view: str, macros: Mapping[str, str], name: str) -> tuple[list[range], set[str]] | None:
    """(where the code is that can end up in the function, the macros that it uses): its body, what
    that calls in turn, and every function that is only for this file. None without such a body."""
    found = list(functions(view))
    work = [f for f in found if _last_part(f.name) == _simple_name(name)]
    if not work:
        return None
    work += [f for f in found if f not in work and _is_local(view, f)]
    bodies, used, seen = [], set(), set()
    while work:
        function = work.pop()
        if function.offset in seen:
            continue
        seen.add(function.offset)
        start = view.index(function.body, function.offset)
        bodies.append(range(start, start + len(function.body)))
        words = set(_WORD.findall(function.body))
        while more := {word for own in words & macros.keys() for word in _WORD.findall(macros[own])} - words:
            words |= more
        used |= words & macros.keys()
        work += [f for f in found if _last_part(f.name) in words]
    return bodies, used


def _intrinsics(text: str, words: Sequence[int], name: str) -> Iterator[Finding]:
    """Vector intrinsics that the original cannot have had. In a function that has nothing to do
    with the one that is judged they are for review: that one may be a vector function."""
    has_moves, has_work = _families(words)
    code = blanked(joined(text))
    macros: dict[str, str] = {}
    for match in _MACRO.finditer(code):
        macros[match[1]] = f"{macros.get(match[1], '')} {match[2]}"
    patterns = [pattern for pattern, is_there in ((_MEMORY, has_moves), (_ARITHMETIC, has_work)) if not is_there]
    for view in views(code):
        parts = _own_parts(view, macros, name)
        for pattern in patterns:
            for match in pattern.finditer(view):
                is_own = parts is None or any(match.start() in body for body in parts[0])
                why = f"{match[1]}: the original has no such instruction"
                yield Finding(FORCED, line_of(view, match.start()), why, "ban" if is_own else "review")
            for macro in _MACRO.finditer(code):
                if match := pattern.search(macro[2]):
                    is_own = parts is None or macro[1] in parts[1]
                    why = f"{match[1]} in {macro[1]}: the original has no such instruction"
                    yield Finding(FORCED, line_of(code, macro.start()), why, "ban" if is_own else "review")


def x360_policy(shared: Mapping[str, str], words: Sequence[int], name: str) -> LintPolicy:
    """`shared` are the project's headers, `words` the original function called `name`."""

    def check(text: str, path: str) -> Iterable[Finding]:
        others = {own: header for own, header in shared.items() if own != path}
        yield from _duplicates(text, others)
        yield from _hidden_code(text)
        yield from _placeholders(text)
        yield from _intrinsics(text, words, name)

    return LintPolicy(extra_checks=(check,))


def lint_x360(
    text: str, path: str, shared: Mapping[str, str], words: Sequence[int], name: str = ""
) -> LintReport:
    """Judge one source for the function that it is to match."""
    return lint_source(text, path, x360_policy(shared, words, name), beside=shared.values())
