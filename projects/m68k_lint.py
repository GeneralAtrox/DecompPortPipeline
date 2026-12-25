"""What the C of a Mega Drive routine must not hold, beside what every matched source must not.

A candidate is compiled for this machine and run. So the rules serve two ends: the C has to read as a
source, and it may do nothing but work on the console's registers and memory through the kit's own
functions. It cannot name a function of Windows or of the C library, or reach memory by an address.
"""
from __future__ import annotations

import re
from functools import partial
from typing import Iterable, Iterator, Sequence

from matching.m68k_spec import M68kRoutineSpec
from modes.lint_text import CONTROL, Finding, blanked, functions, joined, line_of, views
from modes.mode_a_lint import LintPolicy, LintReport, lint_source

HEADERS = frozenset({"gen_native.h", "native_c.h"})
MEMORY = frozenset({"gen_load", "gen_store"})
DEVICE = frozenset({"gen_device_rd", "gen_device_wr"})
HELPERS = MEMORY | DEVICE | {"gen_native_charge", "gen_observe", "gen_call"}
MOST_DATA = 32  # bytes in one table. What is larger was in the cartridge, and is read from there
_SIZES = {"u8": 1, "s8": 1, "char": 1, "u16": 2, "s16": 2, "short": 2, "u64": 8, "s64": 8}
_DIRECTIVE = re.compile(r"^[ \t]*#[ \t]*(\w*)[ \t]*([^\n]*)", re.MULTILINE)
_MACRO = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)(\(?)[ \t]*([^\n]*)", re.MULTILINE)
_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_NUMBER = re.compile(r"\(?\s*(0[xX][0-9a-fA-F]+|\d+)[uUlL]*\s*\)?")
_TABLE = re.compile(r"\b(\w+)\s+\w+\s*(?:\[[^\]]*\]\s*)+=\s*\{")
_WORD = r"(?:(?:const|unsigned|signed|struct|long|short)\s+)*\w+"
_RAW = {  # each is a rule of its own words
    "raw host pointer cast": rf"\(\s*{_WORD}\s*(?:const\s*)?\*[\s*]*(?:const\s*)?\)",
    "raw host pointer cast into ram[] or rom[]": r"&\s*(?:ram|rom)\b|\b(?:ram|rom)\b(?!\s*\[)",
    "a pointer without a type": r"\bvoid\s*(?:const\s*)?\*",
    "a type that is a pointer": r"\btypedef\b[^;{}]*\*",
    "a pointer to a function": r"\(\s*\*+\s*\w*\s*(?:\[[^\]]*\]\s*)?\)\s*\(",
    "a union, which shows the host's byte order": r"\bunion\b",
    "a write to rom[]": r"\brom\s*\[[^;]*?\]\s*(?:<<|>>|[-+*/%&|^])?=(?!=)|(?:\+\+|--)\s*rom\b|\brom\s*\[[^\]]*\]\s*(?:\+\+|--)",
    "the kit's own state": r"\bm68k\s*\.\s*(?:cyc|ipl|stopped)\b|\bm68k\b(?!\s*\.)",
    "a name that is the compiler's": r"(?<![\w.])_\w*",
    "extern": r"\bextern\b",
    "a digraph or trigraph": r"<[:%]|%[:>]|:>|\?\?[=/'()!<>-]",
    "two joined names": r"##",
}
_RAW_RULES = {text: re.compile(pattern) for text, pattern in _RAW.items()}
_PLACEHOLDER = re.compile(
    r"\b(?:(?:sub|loc|var|arg|fun|func|fn|lab|dat|unk|off|byte|word|dword|field)_(?:0x)?[0-9a-f]+|[da][0-7]_\d+)\b",
    re.IGNORECASE,
)


def lint_m68k_source(source: str, spec: M68kRoutineSpec) -> LintReport:
    """Judge one candidate. Nothing with a `ban` in it may be compiled."""
    policy = LintPolicy(strict_no_quirk_comments=True, extra_checks=(partial(_findings, spec),))
    return lint_source(source, "work.c", policy)


def _findings(spec: M68kRoutineSpec, text: str, path: str) -> Iterable[Finding]:
    whole = joined(text)
    code = blanked(whole)
    own = {one.name for view in views(code) for one in functions(view)}
    macros = {match[1]: match[3] for match in _MACRO.finditer(code)}
    yield from _directives(whole)
    for text_of, rule in _RAW_RULES.items():
        for match in rule.finditer(code):
            yield Finding("m68k-memory", line_of(code, match.start()), f"{text_of}: {match[0].strip()}")
    for match in _PLACEHOLDER.finditer(code):
        yield Finding("placeholder-name", line_of(code, match.start()), match[0])
    if spec.symbol not in own:
        yield Finding("m68k-symbol", 1, f"no function {spec.symbol}")
    yield from _calls(code, own, macros)
    yield from _state(code, own)
    yield from _data(whole, code)
    yield from _promises(code, macros, spec)


def _directives(whole: str) -> Iterator[Finding]:
    """A source has one meaning: it cannot ask who compiles it."""
    for match in _DIRECTIVE.finditer(whole):
        name = match[2].strip().strip('"<>')
        if match[1] == "define" or match[1] == "include" and name in HEADERS:
            continue
        yield Finding("m68k-directive", line_of(whole, match.start()), match[0].strip())


def _calls(code: str, own: set[str], macros: dict[str, str]) -> Iterator[Finding]:
    known = HELPERS | own | macros.keys() | CONTROL
    for match in _CALL.finditer(code):
        if match[1] not in known:
            yield Finding("m68k-call", line_of(code, match.start()), f"{match[1]} is no function of the kit or of this file")


def _outside(code: str) -> Iterator[tuple[int, str]]:
    """The declarations outside of functions, each with its offset. What braces hold is left out."""
    text = re.sub(r"^[ \t]*#[^\n]*", lambda match: " " * len(match[0]), code, flags=re.MULTILINE)
    kept, depth, body = [], 0, False
    for at, one in enumerate(text):
        if one == "{":
            body = body if depth else "".join(kept).rstrip().endswith(")")
            depth += 1
        elif one == "}":
            depth -= 1
            kept.append(";" if body and not depth else " ")
            continue
        kept.append(one if not depth or one == "\n" else " ")
    at = 0
    for part in "".join(kept).split(";"):
        if part.strip():
            yield at + len(part) - len(part.lstrip()), " ".join(part.split())
        at += len(part) + 1


def _state(code: str, own: set[str]) -> Iterator[Finding]:
    """All state is the console's, or a loaded one would not bring it back."""
    for at, text in _outside(code):
        if re.match(r"typedef\b|enum\b[^=]*$|struct\s+\w+$", text):
            continue
        head = text.partition("=")[0]
        if "(" in head:
            name = _CALL.search(head)
            if name and name[1] not in own:
                yield Finding("m68k-call", line_of(code, at), f"{name[1]} is declared, but not in this file")
        elif not re.search(r"\bconst\b", head) or "*" in head:
            yield Finding("m68k-state", line_of(code, at), f"a variable outside of functions: {head.strip()}")
    for match in re.finditer(r"(?<=[;{}])\s*static\b(?!\s+const\b)[^;(]*[;=]", code):
        yield Finding("m68k-state", line_of(code, match.end()), "a variable that outlives its function")


def _data(whole: str, code: str) -> Iterator[Finding]:
    """The cartridge's own tables stay in the cartridge."""
    for match in _TABLE.finditer(code):
        depth, end = 1, match.end()
        while depth and end < len(code):
            depth += (code[end] == "{") - (code[end] == "}")
            end += 1
        count = sum(bool(part.strip(" \t\n{}")) for part in code[match.end() : end - 1].split(","))
        if (size := count * _SIZES.get(match[1], 4)) >= MOST_DATA:
            text = f"a table of {size} bytes: read it from the cartridge with gen_load"
            yield Finding("m68k-rom-dump", line_of(code, match.start()), text)
    for number, line in enumerate(code.split("\n"), 1):
        if '"' in line and not line.lstrip().startswith("#"):
            yield Finding("m68k-rom-dump", number, "a string, which no routine has a use for")


def _numbers(code: str, helper: str, macros: dict[str, str]) -> Iterator[tuple[int, int | None]]:
    """The line and the argument of each use of a helper; None where that is no plain number."""
    for match in re.finditer(rf"\b{helper}\s*\(([^()]*(?:\([^()]*\))?[^()]*)\)", code):
        text = match[1].strip()
        found = _NUMBER.fullmatch(macros.get(text, text).strip())
        yield line_of(code, match.start()), int(found[1], 0) if found else None


def _promises(code: str, macros: dict[str, str], spec: M68kRoutineSpec) -> Iterator[Finding]:
    """What the manifest and the observers rely on."""
    seen = set()
    for line, place in _numbers(code, "gen_observe", macros):
        if place is None:
            yield Finding("m68k-observer", line, "gen_observe takes the address itself, as a number")
        elif place not in spec.observer_pcs:
            yield Finding("m68k-observer", line, f"gen_observe({place:#x}) is no observer of the routine")
        seen.add(place)
    for place in spec.observer_pcs:
        if place not in seen:
            yield Finding("m68k-observer", 1, f"the observer at {place:#x} is never told: no gen_observe({place:#x})")
    targets = {stub.target for stub in spec.callee_stubs}
    for line, place in _numbers(code, "gen_call", macros):
        if place is not None and place not in targets:
            yield Finding("m68k-call", line, f"gen_call({place:#x}) is no callee of the routine")
    yield from _agrees(code, sorted(DEVICE), spec.device, f"{spec.symbol}_DEVICE is", spec)
    yield from _agrees(code, ["gen_native_charge"], spec.cycles_fixed is None, "ranged cycles are", spec)


def _agrees(
    code: str, helpers: Sequence[str], is_declared: bool, what: str, spec: M68kRoutineSpec
) -> Iterator[Finding]:
    used = re.search(rf"\b(?:{'|'.join(helpers)})\s*\(", code)
    if used and not is_declared:
        yield Finding("m68k-manifest", line_of(code, used.start()), f"{used[0].strip(' (')} is used, but {what} not declared")
    elif is_declared and not used:
        yield Finding("m68k-manifest", 1, f"{what} declared, but {' or '.join(helpers)} is never used")
