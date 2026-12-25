"""What the C of a Mega Drive routine must not hold, beside what every matched source must not.

A candidate is compiled for this machine and run. So the rules serve two ends: the C has to read as a
source, and it may do nothing but work on the console's registers and memory through the kit's own
functions. It cannot name a function of Windows or of the C library, or reach memory by an address.

The rules read the text twice: as it is written, and as it is once every macro stands for its body.
What only a compiler can tell is asked of the object, in `m68k_object`.
"""
from __future__ import annotations

import re
from functools import partial
from typing import Iterable, Iterator

from matching.m68k_object import CHARGE, DEVICE, HELPERS
from matching.m68k_spec import M68kRoutineSpec
from modes.lint_text import CONTROL, Finding, blanked, closing, functions, joined, line_of, words_of
from modes.mode_a_lint import LintPolicy, LintReport, lint_source
from projects.m68k_macros import KIT, expanded
from projects.m68k_words import memory_faults, state_faults

HEADERS = frozenset({"gen_native.h", "native_c.h"})
MOST_DATA = 32  # bytes in one table. What is larger was in the cartridge, and is read from there
_SIZES = {"u8": 1, "s8": 1, "char": 1, "u16": 2, "s16": 2, "short": 2, "u64": 8, "s64": 8}
_DIRECTIVE = re.compile(r"^[ \t]*#[ \t]*(\w*)[^\n]*", re.MULTILINE)
_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_NUMBER = re.compile(r"(0[xX][0-9a-fA-F]+|\d+)[uUlL]*")
_TABLE = re.compile(r"\b(\w+)\s+(?:const\s+)?\w+\s*(?:\[[^\]]*\]\s*)+=\s*\{")
_RAW = {  # each is a rule of its own words
    "a name that is the compiler's": r"(?<![\w.])_\w*",
    "a digraph or trigraph": r"<[:%]|%[:>]|:>",
    "two joined names": r"##",
    "a backslash": r"\\",
}
_RAW_RULES = {text: re.compile(pattern) for text, pattern in _RAW.items()}
_UNREAD = {  # what compilers read in different ways, in the text as it came
    "a digraph or trigraph": re.compile(r"\?\?[=/'()!<>-]"),
    "a backslash with blanks behind it": re.compile(r"\\[ \t]+\n"),
    "a character that is no text": re.compile(r"[^\n\t -~]"),
}
_PLACEHOLDER = re.compile(
    r"\b(?:(?:sub|loc|var|arg|fun|func|fn|lab|dat|unk|off|byte|word|dword|field)_(?:0x)?[0-9a-f]+|[da][0-7]_\d+)\b",
    re.IGNORECASE,
)


def lint_m68k_source(source: str, spec: M68kRoutineSpec) -> LintReport:
    """Judge one candidate. Nothing with a `ban` in it may be compiled."""
    policy = LintPolicy(strict_no_quirk_comments=True, extra_checks=(partial(_findings, spec),))
    return lint_source(source, "work.c", policy)


def _findings(spec: M68kRoutineSpec, text: str, path: str) -> Iterable[Finding]:
    text = text.replace("\r\n", "\n")
    for what, rule in _UNREAD.items():
        for match in rule.finditer(text):
            yield Finding("m68k-memory", line_of(text, match.start()), f"{what}: {match[0].strip()!r}")
    whole = joined(text)
    code = blanked(whole)
    read, faults = expanded(code)
    yield from faults
    yield from _directives(whole, code)
    for one in dict.fromkeys((code, read)):
        for what, rule in _RAW_RULES.items():
            for match in rule.finditer(one):
                yield Finding("m68k-memory", line_of(one, match.start()), f"{what}: {match[0].strip()}")
    for match in _PLACEHOLDER.finditer(code):
        yield Finding("placeholder-name", line_of(code, match.start()), match[0])
    own = {one.name for one in functions(read)}
    if spec.symbol not in own:
        yield Finding("m68k-symbol", 1, f"no function {spec.symbol}")
    for name in sorted(own & KIT):
        yield Finding("m68k-symbol", 1, f"{name} is the kit's own name")
    yield from _calls(read, own)
    for at, rule, what in (*memory_faults(read), *state_faults(read, own)):
        yield Finding(rule, line_of(read, at), what)
    yield from _data(code, read)
    yield from _promises(_live(read, spec.symbol), spec)


def _directives(whole: str, code: str) -> Iterator[Finding]:
    """A source has one meaning: it cannot ask who compiles it. A directive is one also behind a
    comment, so it is looked for in the code, and read in the whole text."""
    for match in _DIRECTIVE.finditer(code):
        line = whole[match.start() : match.end()]
        named = re.search(r"#[ \t]*include[ \t]*(?:\"([^\"]*)\"|<([^>]*)>)[ \t]*$", line)
        if match[1] == "define" or named and (named[1] or named[2]) in HEADERS:
            continue
        yield Finding("m68k-directive", line_of(whole, match.start()), line.strip())


def _calls(read: str, own: set[str]) -> Iterator[Finding]:
    known = HELPERS | own | CONTROL
    for match in _CALL.finditer(read):
        if match[1] not in known:
            yield Finding("m68k-call", line_of(read, match.start()), f"{match[1]} is no function of the kit or of this file")


def _data(code: str, read: str) -> Iterator[Finding]:
    """The cartridge's own tables stay in the cartridge."""
    for match in _TABLE.finditer(read):
        depth, end = 1, match.end()
        while depth and end < len(read):
            depth += (read[end] == "{") - (read[end] == "}")
            end += 1
        count = sum(bool(part.strip(" \t\n{}")) for part in read[match.end() : end - 1].split(","))
        if (size := count * _SIZES.get(match[1], 4)) >= MOST_DATA:
            text = f"a table of {size} bytes: read it from the cartridge with gen_load"
            yield Finding("m68k-rom-dump", line_of(read, match.start()), text)
    for number, line in enumerate(code.split("\n"), 1):
        if '"' in line and not re.match(r"[ \t]*#[ \t]*include\b", line):
            yield Finding("m68k-rom-dump", number, "a string, which no routine has a use for")


def _live(read: str, symbol: str) -> str:
    """The text with the bodies of those functions blank that the routine never comes to."""
    found = {one.name: one for one in functions(read)}
    pending, seen = [symbol], set()
    while pending:
        if (name := pending.pop()) in found and name not in seen:
            seen.add(name)
            pending += [word.text for word in found[name].words]
    for name, one in found.items():
        if name not in seen:
            at = read.index(one.body, one.offset)
            read = read[:at] + re.sub(r"[^\n]", " ", one.body) + read[at + len(one.body) :]
    return read


def _numbers(live: str, helper: str) -> Iterator[tuple[int, int | None]]:
    """The line and the argument of each use of a helper; None where that is no plain number."""
    words = words_of(live)
    for at, word in enumerate(words[:-1]):
        if word.text != helper or words[at + 1].text != "(":
            continue
        inside = [one.text for one in words[at + 2 : closing(words, at + 1)]]
        while len(inside) > 2 and inside[0] == "(" and inside[-1] == ")":
            inside = inside[1:-1]
        found = _NUMBER.fullmatch("".join(inside)) if len(inside) == 1 else None
        yield line_of(live, word.start), int(found[1], 0) if found else None


def _promises(live: str, spec: M68kRoutineSpec) -> Iterator[Finding]:
    """What the manifest and the observers rely on. Only what the routine can come to counts."""
    seen = set()
    for line, place in _numbers(live, "gen_observe"):
        if place is None:
            yield Finding("m68k-observer", line, "gen_observe takes the address itself, as a number")
        elif place not in spec.observer_pcs:
            yield Finding("m68k-observer", line, f"gen_observe({place:#x}) is no observer of the routine")
        seen.add(place)
    for place in spec.observer_pcs:
        if place not in seen:
            yield Finding("m68k-observer", 1, f"the observer at {place:#x} is never told: no gen_observe({place:#x})")
    targets = {stub.target for stub in spec.callee_stubs}
    for line, place in _numbers(live, "gen_call"):
        if place is not None and place not in targets:
            yield Finding("m68k-call", line, f"gen_call({place:#x}) is no callee of the routine")
    yield from _agrees(live, DEVICE, spec.device, f"{spec.symbol}_DEVICE is")
    yield from _agrees(live, CHARGE, spec.cycles_fixed is None, "ranged cycles are")


def _agrees(live: str, helpers: frozenset[str], is_declared: bool, what: str) -> Iterator[Finding]:
    names = sorted(helpers)
    used = re.search(rf"\b(?:{'|'.join(names)})\s*\(", live)
    if used and not is_declared:
        yield Finding("m68k-manifest", line_of(live, used.start()), f"{used[0].strip(' (')} is used, but {what} not declared")
    elif is_declared and not used:
        yield Finding("m68k-manifest", 1, f"{what} declared, but {' or '.join(names)} is never used")
