"""What no Xbox 360 source may have, looked for in what the compiler reads: a macro can put together a
word, a type or a number that the source as it is written does not show.

Only the project's text is judged. The kit's headers have such definitions of their own, and which of
them they have can depend on a macro that the project defines, such as `INITGUID`. So a line that they
also have behind nothing but the plain macros of the project is the kit's.
"""
from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Container, Iterator, Mapping, Sequence

from core.worker_policy import expanded_refusal
from modes.lint_code import identifiers
from modes.lint_text import Finding, blanked, joined, line_of
from modes.mode_a_lint import ANY_COPY, LintPolicy, lint_source
from projects.x360_lint import DUPLICATE_TYPE, RAW_BYTES, hidden_code, placeholders, type_names
from projects.x360_macros import TextTooLarge
from projects.x360_preprocessed import KitLine, Preprocessed
from projects.x360_text import UnreadableText, with_headers, without_loose_joints

_BY_NUMBER = re.compile(r"\b(?:__?emit(?:__)?|_?_?asm(?:__)?)\b")
_DIRECTED = re.compile(r"pragma|declspec|attribute|\$", re.I)
_KIT_INCLUDE = re.compile(r"^[ \t]*#[ \t]*include\b", re.M)
# Without a value, or with a number: this chooses an arm of the kit's `#if`s and gives it no word.
_PLAIN_MACRO = re.compile(
    r"^[ \t]*#[ \t]*(?:define[ \t]+(\w+)(?:[ \t]+(\(?[ \t]*-?[ \t]*\d\w*[ \t]*\)?))?|undef[ \t]+(\w+))[ \t]*$", re.M
)
_DIRECTIVE = re.compile(r"^[ \t]*#[^\n]*", re.M)
_CLASS = re.compile(r"\b(?:struct|class|union)\b(?:[^;{}()=]|\((?:[^()]|\([^()]*\))*\))*\{")
_KIT_CASTS = "offset-cast"  # the kit's `__lvx` and `__stvx` are macros of such casts in 14.00
_COUNTED = re.compile(r"arg\d+")  # what a macro calls the arguments of one template after the other
_BRACE = re.compile(r"[{}]")
Row = tuple[str, int, str]  # file, number, code of a line


def plain_macros(text: str, path: str, headers: Mapping[str, str]) -> str:
    """The directives with which a source sets up the kit's headers, without any that gives a word."""
    try:
        code = with_headers(text, path, {name: header for name, header in headers.items() if name != path}).code
    except (UnreadableText, TextTooLarge):
        return ""
    last = max((found.start() for found in _KIT_INCLUDE.finditer(code)), default=0)
    return "".join(
        f"#undef {found[1] or found[3]}\n" + (f"#define {found[1]} {found[2] or ''}\n" if found[1] else "")
        for found in _PLAIN_MACRO.finditer(code, 0, last)
    )


def expanded_findings(
    read: Preprocessed, path: str, text: str, headers: Mapping[str, str], kit_behind: Callable[[str], Container[KitLine]]
) -> list[Finding]:
    """`text` is the source, which the lint calls `path` and has passed, and `kit_behind` gives the
    lines of the kit's headers behind some directives. A name, a type, an array or a selectany that a
    header has as it is written is no matter of the one source that is judged here, and neither is a type
    that a macro puts into one class after the other, such as `Super`."""
    own, of_kit = _rows(read, 0, read.own_parts), _rows(read, read.own_parts, len(read.whole.parts))
    by_file: dict[str, list[Row]] = {}
    for row in own:
        by_file.setdefault(row[0], []).append(row)
    written = {_plain(file): _written(header) for file, header in headers.items() if file != path}
    shared: dict[str, list[str]] = {}
    for file, rows in by_file.items():
        for name in type_names(_outside_classes(_code(rows))) if file != read.path else ():
            shared.setdefault(name, []).append(file)
    known = {name: file for file, code in written.items() for name in type_names(_DIRECTIVE.sub("", code))}
    known |= {name: files[0] for name, files in shared.items()}
    found = list(_placed(own, _anywhere(_code(own))))
    for line in _copies_and_code(_code(own)):
        file, number, _ = own[line.line - 1]
        as_written = _copies_and_code(_DIRECTIVE.sub("", written.get(_plain(file), "")))
        if file == read.path or (line.rule, number) not in {(one.rule, one.line) for one in as_written}:
            found += _placed(own, [line])
    for file, rows in by_file.items():
        code = _code(rows)
        if file == read.path:
            beside = [_code(others) for other, others in by_file.items() if other != file]
            policy = LintPolicy(extra_checks=(lambda whole, _: (*_types(whole, known), *placeholders(whole)),))
            found += _placed(rows, (one for one in lint_source(code, path, policy, beside).bans if one.rule != _KIT_CASTS))
            continue
        as_written = written.get(_plain(file), "")
        types, words = type_names(as_written), set(re.findall(r"\w+", as_written))
        others = {
            name: other for name, files in shared.items() if name not in types for other in files if other != file
        }  # fmt: skip
        names = [one for one in _names(code) if one.text not in words and not _COUNTED.fullmatch(one.text)]
        found += _placed(rows, (*_types(code, others), *names))
    if any(_in_kit(of_kit, known)):
        lines = kit_behind(plain_macros(text, path, headers))
        found += _in_kit([row for row, line in zip(of_kit, read.changed) if line not in lines], known)
    return list(dict.fromkeys(found))


def _written(header: str) -> str:
    return blanked(joined(without_loose_joints(header)))


def _outside_classes(code: str) -> str:
    """The code without what is in the braces of a class. Every line keeps its number."""
    pieces, at = [], 0
    while found := _CLASS.search(code, at):
        depth, end = 0, len(code)
        for brace in _BRACE.finditer(code, found.end() - 1):
            depth += 1 if brace[0] == "{" else -1
            if not depth:
                end = brace.start()
                break
        pieces += [code[at : found.end()], "\n" * code.count("\n", found.end(), end)]
        at = end
    return "".join((*pieces, code[at:]))


def _rows(read: Preprocessed, first: int, last: int) -> list[Row]:
    found = []
    for _, file, code, begin in read.whole.parts[first:last]:
        lines = code[begin:].removesuffix("\n").split("\n")
        found += [(file, number, line) for number, line in enumerate(lines, line_of(code, begin))]
    return found


def _code(rows: Sequence[Row]) -> str:
    return "\n".join(line for _, _, line in rows)


def _placed(rows: Sequence[Row], findings: Iterator[Finding] | Sequence[Finding]) -> Iterator[Finding]:
    """With the file and line that each line of the joined text is from."""
    for found in findings:
        file, number, _ = rows[found.line - 1]
        yield Finding(found.rule, number, f"{file}:{number}: with its macros replaced: {found.text}")


def _in_kit(rows: Sequence[Row], known: Mapping[str, str]) -> Iterator[Finding]:
    code = _code(rows)
    return _placed(rows, (*_anywhere(code), *_copies_and_code(code), *_types(code, known), *_names(code)))


def _anywhere(code: str) -> Iterator[Finding]:
    """What no file may have. It can begin in one and end in another."""
    by_number = list(_BY_NUMBER.finditer(code))
    for found in by_number:
        yield Finding("assembler" if "asm" in found[0] else RAW_BYTES, line_of(code, found.start()), found[0])
    if (found := _DIRECTED.search(code)) and not by_number and (why := expanded_refusal(code.encode("latin-1", "replace"))):
        yield Finding("policy", line_of(code, found.start()), why)


def _copies_and_code(code: str) -> Iterator[Finding]:
    """Definitions that any other may replace, and instructions in arrays."""
    for found in ANY_COPY.finditer(code):
        yield Finding("policy", line_of(code, found.start()), "a definition that any other may replace: selectany")
    yield from hidden_code(code)


def _types(code: str, known: Mapping[str, str]) -> Iterator[Finding]:
    for name, line in type_names(code).items():
        if name in known:
            yield Finding(DUPLICATE_TYPE, line, f"{name} is already in {known[name]}")


def _names(code: str) -> Iterator[Finding]:
    yield from (found for found in identifiers(code) if found.severity == "ban")
    yield from placeholders(code)


def _plain(name: str) -> str:
    return posixpath.normpath(name.replace("\\", "/")).casefold()
