"""Whether the words of a Mode B blocker show anything. They are read by their form: a person still
judges whether they are true, but filler and excuses do not get that far."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

_EMPTY = re.compile(
    r"\W*(?:unknown|todo|tbd|n/?a|none|hard|too hard|does(?: no|n')t match|not matching|later|\?+)\W*",
    re.IGNORECASE,
)
_LONG_WORD = 6
_LEAST_LETTERS = 3  # different ones, in a long word
_PLACEHOLDER = re.compile(r"\b(?:lorem|ipsum|asdf\w*|qwert\w*|foo|foobar|blah|xxx+|placeholder)\b", re.IGNORECASE)

_ADDRESS = re.compile(r"\b0x([0-9a-fA-F]{3,16})\b|\b([0-9a-fA-F]{8})\b")
_VERSION = re.compile(r"\b\d{1,2}\.\d{1,3}\.\d{2,5}(?:\.\d+)*\b")
_DIAGNOSTIC = re.compile(r"\b(?:LNK|C|D|L)\d{4}\b|\bmw(?:ld|cc)\w*:\s*\S+", re.IGNORECASE)
_FIELD = re.compile(
    r"\b(?:rich(?:_header)?|fingerprint|compiler|linker|section|producer|comp_?id|build|version|sha\d*|md5|signature)"
    r"\s*[=:]\s*(\S+)", re.IGNORECASE,
)  # fmt: skip
_SECTION = re.compile(r"(?<![\w/\\])\.(?:text|r?data|s?data2?|s?bss2?|rodata|init|ctors|dtors|idata|reloc|CRT)\b[\w$]*")
_UNIT = re.compile(r"\b([\w+-]+)\.(?:obj|o|c|cc|cpp|cxx|lib|a|asm|s)\b", re.IGNORECASE)
_LISTING = re.compile(r"\b[\w-]+\.(?:map|ld|lcf)\b|\bsplits\.txt\b|\bmap\s*:", re.IGNORECASE)
_RELATION = re.compile(
    r"\b(?:before|after|between|behind|precede\w*|follow\w*|first|last|order(?:ed)?|merge[ds]?|fold(?:ed|s)?"
    r"|overlay|overlaps?|placed?|lies|stands?|address(?:es)?|at)\b", re.IGNORECASE,
)  # fmt: skip
_PLACED = re.compile(
    r"\b(?:data|code|sections?|segments?|units?|objects?|vtables?|vftables?|comdats?|overlays?|functions?|constants?"
    r"|strings?|address(?:es)?|librar(?:y|ies))\b", re.IGNORECASE,
)  # fmt: skip
# Blockers with a name of their own.
CONSTRAINTS = frozenset(
    "fixed_section_order section_order icf_merge icf_fold comdat_order comdat_selection overlay_layout "
    "link_order_mismatch link_order unit_order object_order library_order data_order bss_order common_order "
    "fixed_address section_alignment".split()
)


def is_junk(text: str) -> bool:
    """Nothing, a shrug, or keys held down: `aaaaaaaaaaaaaaaa`, `0x11111111`, `abababab`."""
    if not text.strip() or _EMPTY.fullmatch(text) or _PLACEHOLDER.search(text):
        return True
    words = re.findall(r"[^\W_]+", text)
    letters = {letter for word in words for letter in word.casefold()}
    if len(letters) < _LEAST_LETTERS:
        return True
    return any(
        len(word) >= _LONG_WORD and len(set(word.casefold().removeprefix("0x"))) < _LEAST_LETTERS
        and not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]*0{3,}[0-9a-fA-F]*", word)
        for word in words
    )  # fmt: skip


def names_an_order(reason: str) -> bool:
    """Whether a reason says what the linker puts where: a constraint by its name, or a place or an
    order together with what has it."""
    if any(word.casefold() in CONSTRAINTS for word in re.findall(r"\w+", reason)):
        return True
    what = _SECTION.search(reason) or _UNIT.search(reason) or _PLACED.search(reason) or any(_addresses(reason))
    return bool(what and _RELATION.search(reason))


def _addresses(text: str) -> Iterator[int]:
    for prefixed, plain in _ADDRESS.findall(text):
        digits = prefixed or plain
        if len(set(digits.casefold())) > 1 and (prefixed or re.search(r"\d", digits)):
            yield int(digits, 16)


def _shows_a_compiler(text: str) -> bool:
    fields = [value for value in _FIELD.findall(text) if re.search(r"\d", value) and not is_junk(value)]
    return bool(fields or _VERSION.search(text) or _DIAGNOSTIC.search(text) or any(_addresses(text)))


def _shows_an_order(text: str) -> bool:
    units, sections = {name.casefold() for name in _UNIT.findall(text)}, set(_SECTION.findall(text))
    things, places = len(units) + len(sections), set(_addresses(text))
    if places and (things or _LISTING.search(text)) or _DIAGNOSTIC.search(text):
        return True
    return things >= 2 and bool(_RELATION.search(text) or _LISTING.search(text))


def has_proof(kind: str, evidence: Iterable[str]) -> bool:
    """Whether one piece of evidence has the form of a tool's output that bears on this blocker."""
    shows = _shows_a_compiler if kind == "compiler_gap" else _shows_an_order
    return any(map(shows, evidence))
