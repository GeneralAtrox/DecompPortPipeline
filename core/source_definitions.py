"""Which functions and variables a source defines itself, told from its text as its own compiler
expands it, and whether an object holds one of them beside the function that was asked for.

A linker takes any copy of an inline function, a template or a `selectany` variable, so an object may
have some from the headers. One that the source brings along is an invention, whatever it is called:
the game has its own. What a compiler makes for a class, such as its table, has no definition in the
text and is let through.
"""
from __future__ import annotations

import re
from collections.abc import Iterator

from core.c_phases import code_readings
from formats import ObjectUnit

_CONTROL = frozenset(
    "if for while switch catch return else do try sizeof __except __finally".split()
)
_DIRECTIVE = re.compile(r"^[ \t]*#[^\n]*", re.MULTILINE)
_INSTANCE = re.compile(r"\btemplate\b(?!\s*<)")
_OPERATOR = re.compile(r"\boperator\b\s*([^()]*)$")
_NAME = re.compile(r"(~?)\s*(\w+)\s*$")
_DECLARATOR = re.compile(r"\s*(?:\w+\s+)*(?:[*&]|[\w:<>, ]+::\s*\*)")  # as in `int (*f(int))(int)`
_TEMPLATE_MEMBER = re.compile(r"\s*template\s*<.*::\s*(\w+)\s*(?:\[[^\]]*\]\s*)*(?:=.*|\(.*)?", re.DOTALL)
_OLD_STYLE = re.compile(r"(\w+)\s*\([\w\s,]*\)\s*[A-Za-z_][\w\s*,\[\]]*;[^(){}]*\{")
_WEAK = re.compile(r"\b_*weak_*\b")
_MSVC_NAME = re.compile(r"\?(?:\?\$)?(\w+)@")
_MSVC_MADE = re.compile(r"\?\?_[7-9A-TW-Z]")  # tables, literals, type records, deleting destructors
_MWCC_NAME = re.compile(r"(\w+?)(?:<.*>)?__(?=[CFQ\d])")
_MWCC_SPECIAL = re.compile(r"__(\w+?)__(.*)")


def _closing(text: str, start: int) -> int:
    """Where the parenthesis at `start` closes, or the end of the text."""
    depth = 0
    for index in range(start, len(text)):
        depth += (text[index] == "(") - (text[index] == ")")
        if not depth:
            return index
    return len(text)


def _without_arguments(text: str) -> str:
    """The text without the `<...>` at its end."""
    text = text.rstrip()
    if not text.endswith(">"):
        return text
    depth = 0
    for index in range(len(text) - 1, -1, -1):
        depth += (text[index] == ">") - (text[index] == "<")
        if not depth:
            return text[:index]
    return text


def _declared(head: str) -> Iterator[str]:
    """Every name with parentheses behind it that stands in no other parentheses. One of them is the
    function's; the others, such as `__declspec`, are the name of nothing in an object."""
    at = 0
    while (start := head.find("(", at)) >= 0:
        end = _closing(head, start)
        before = head[at:start]
        if found := _OPERATOR.search(before):
            yield f"operator{''.join(found[1].split())}"
        elif found := _NAME.search(_without_arguments(before)):
            yield found[1] + found[2]
        inside = head[start + 1 : end]
        if not (found and found[0].strip() in _CONTROL) and _DECLARATOR.match(inside):
            yield from _declared(inside)
        at = end + 1


def defined_names(code: str) -> frozenset[str]:
    """The functions with a body in the text, wherever it stands, and the static members of class
    templates. `code` has no comments, and its literals are empty."""
    code, found, start = _DIRECTIVE.sub("", code), set(), 0
    for mark in re.finditer(r"[;{}]", code):
        head, start = code[start : mark.start()], mark.end()
        if member := _TEMPLATE_MEMBER.fullmatch(head):
            found.add(member[1])
        if mark[0] == "{":
            found.update(_declared(head))
    found.update(match[1] for match in _OLD_STYLE.finditer(code))
    return frozenset(found - _CONTROL)


def _is_operator(names: frozenset[str], assigns: bool) -> bool:
    """A class has an `operator=` that the compiler makes, so only a written one tells anything."""
    return any(n.startswith("operator") and (n == "operator=") == assigns for n in names)


def is_defined(symbol: str, names: frozenset[str]) -> bool:
    """Whether one of the names is that of a decorated symbol of MSVC or CodeWarrior."""
    symbol = re.sub(r"#\d+$", "", symbol)
    if symbol.startswith("??") and not symbol.startswith("??$"):
        if _MSVC_MADE.match(symbol):
            return False
        if found := re.match(r"\?\??\?([01])(?:\?\$)?(\w+)@", symbol):
            return "~" * int(found[1]) + found[2] in names
        return _is_operator(names, symbol.startswith("??4"))
    if symbol.startswith("?"):
        found = _MSVC_NAME.match(symbol)
        return bool(found) and found[1] in names
    if found := _MWCC_SPECIAL.fullmatch(symbol):
        if found[1] in ("ct", "dt"):
            mark = "~" if found[1] == "dt" else ""
            return any(f"{mark}{n}" in names and f"{len(n)}{n}" in found[2]
                       for n in (name.lstrip("~") for name in names))  # fmt: skip
        return _is_operator(names, found[1] == "as")
    if found := _MWCC_NAME.match(symbol):
        return found[1] in names
    plain = re.sub(r"@\d+$", "", symbol)
    return plain in names or plain[1:] in names


def own_definition(unit: ObjectUnit, name: str, text: bytes) -> str | None:
    """What the source defines beside the function `name`, or None. `text` is what the preprocessor
    makes of the source, without that of the headers."""
    sections = {section.index: section for section in unit.sections}
    loose = [
        symbol
        for symbol in unit.symbols
        if symbol.name != name and symbol.storage_class not in ("section", "label")
        and symbol.section_index in sections
        and (symbol.is_weak or sections[symbol.section_index].is_replaceable)
    ]  # fmt: skip
    for code in code_readings(text):
        if re.search(r"\bselectany\b", code):
            return "a variable of which the linker takes any copy (selectany)"
        for match in _INSTANCE.finditer(code):
            if not code[: match.start()].rstrip().endswith((".", "->", "::", "extern")):
                return "an explicit instance of a template"
        names = defined_names(code)
        words = frozenset(re.findall(r"\w+", code)) if _WEAK.search(code) else frozenset()
        for symbol in loose:
            if is_defined(symbol.name, names if symbol.is_function else names | words):
                what = "another function" if symbol.is_function else "a variable"
                return f"{what}: {symbol.name}"
    return None
