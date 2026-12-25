"""Rules for the C of an SH-2 game: each type is defined once, names of other files are declared in
shared headers only, and nothing is written in assembler.

One header may be the exception: `sh2_gcc_intrinsics.h`, for the few instructions that old GNU C
cannot express. Its hash is given from outside, and each of its functions may hold one instruction.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Mapping, NamedTuple, Sequence

from core.cleanroom import assert_clean_room_path
from formats import ObjectUnit
from matching.sh_verify import UNMAPPED, ShTu, unmapped_in
from projects.sh2_c_text import CText, Directive, Token, read_c
from projects.sh2_compiler_names import COMPILER_HEADERS, COMPILER_TYPES, header_names, is_runtime
from projects.sh2_declared import (
    TYPE_WORDS,
    Names,
    file_level,
    opened,
    tags,
    typedefs,
    without_attributes,
)
from projects.sh2_foreign import foreign_names
from projects.sh2_macros import MacroError, Macros, Stands, expansions, macros_of, moving_conditions, own_names

DUPLICATE_TYPE = "ERR_LINT_DUPLICATE_TYPE"
LOCAL_EXTERN = "ERR_LINT_LOCAL_EXTERN"
INLINE_ASM = "ERR_LINT_FORBIDDEN_INLINE_ASM"
INTRINSIC_HASH = "ERR_LINT_INTRINSIC_HASH_MISMATCH"
UNKNOWN_INCLUDE = "ERR_LINT_UNKNOWN_INCLUDE"
UNREADABLE = "ERR_LINT_UNREADABLE_SOURCE"
INTRINSICS_HEADER = "sh2_gcc_intrinsics.h"
# `asm`, `__asm__` and SHC's `_builtin_asm`, and its pragmas `asm`, `endasm`, `inline_asm`, `inl_asm`
_ASM = re.compile(r"_*(?:builtin_+)?asm_*")
_ASM_PRAGMAS = re.compile(r"_*(?:end|inline_?|inl_?|builtin_)?asm_*", re.I)
_RAW = re.compile(r"(?:[248]?byte|word|long|short|int|ascii|asciz|data|set|org|section|align)", re.I)
_ONE_INSTRUCTION = re.compile(
    r"(?:stc(?:\.l)?|ldc(?:\.l)?|tas\.b|trapa|sleep)(?:[ \t]+[A-Za-z0-9_%#@,+\- \t]+)?", re.I
)


class LintFinding(NamedTuple):
    code: str
    path: str
    line: int
    text: str

    def __str__(self) -> str:
        return f"{self.code} at {self.path}:{self.line}: {self.text}"


def lint_sources(
    headers: Mapping[str, bytes],
    sources: Mapping[str, bytes],
    pins: Mapping[str, str] | None = None,
) -> tuple[LintFinding, ...]:
    """All files of a game by their names. `pins` may give the SHA-256 of the one header above."""
    pins, found = dict(pins or {}), []
    for name in sorted(set(pins) - {INTRINSICS_HEADER}):
        found.append(LintFinding(INTRINSIC_HASH, name, 1, f"only {INTRINSICS_HEADER} can be pinned"))
    space = read_workspace(headers, sources)
    found += space.problems
    files = [(text, True) for text in space.headers.values()]
    files += [(text, False) for text in space.sources.values()]
    seen: dict[tuple[str, str], str] = {}
    externs = _extern_macros(text for text, _ in files)
    shared_macros = macros_of(space.headers.values())
    known = {name.text for text, _ in files for name in _plain_tags(text.tokens)}
    for text, is_header in files:
        path = text.path
        problems = text.problems if is_header else [*text.problems, *text.split]
        found += [LintFinding(UNREADABLE, path, line, what) for line, what in problems]
        for condition in moving_conditions(text, [text for text, _ in files]) if not is_header else ():
            what = "an #if that may mean something else further down"
            found.append(LintFinding(UNREADABLE, path, condition.line, what))
        if is_header and path == INTRINSICS_HEADER and path in pins:
            found += _pinned(text, headers[path], pins.pop(path))
        else:
            found += _assembler(text)
        found += _includes(text, headers)
        try:
            macros = shared_macros if is_header else space.macros(path)
            stands = None if is_header else own_names(text, space.header_macros(path))
            found += _types(text, macros, stands, known, seen)
            found += [] if is_header else _local_externs(text, space, stands, externs)
        except MacroError as error:
            found.append(LintFinding(UNREADABLE, path, 1, str(error)))
    if INTRINSICS_HEADER in pins:
        found.append(LintFinding(INTRINSIC_HASH, INTRINSICS_HEADER, 1, "the pinned header is missing"))
    return tuple(sorted(set(found), key=lambda f: (f.path, f.line, f.code)))


def read_folder(root: str | Path, suffix: str) -> dict[str, bytes]:
    """Every file of `root` with that suffix, by its path there with `/`."""
    folder = assert_clean_room_path(root)
    return {
        path.relative_to(folder).as_posix(): path.read_bytes()
        for path in sorted(folder.rglob("*"))
        if path.is_file() and path.suffix.lower() == suffix
    }


def lint_object(unit: ObjectUnit, tu: ShTu) -> tuple[LintFinding, ...]:
    """Functions that the compiled file has beyond those that `tu` lists, named or not."""
    return tuple(
        LintFinding(UNMAPPED, "", 0, f"{issue.va:#x}: {issue.text}") for issue in unmapped_in(unit, tu)
    )


# Assembler


def _assembler(text: CText) -> list[LintFinding]:
    def finding(line: int, what: str) -> LintFinding:
        return LintFinding(INLINE_ASM, text.path, line, what)

    found = []
    for directive in text.directives:
        words = [token.text for token in directive.tokens]
        if directive.name == "pragma":
            named = [word for word in words if _ASM_PRAGMAS.fullmatch(word)]
            found += [finding(directive.line, f"#pragma {word}") for word in named]
        if directive.name == "define" and "##" in words:
            found.append(finding(directive.line, "`##` can put `asm` together where no check sees it"))
        if directive.name == "assert" or directive.name == "ident":
            found.append(finding(directive.line, f"#{directive.name} writes into the assembler file"))
    for row in (text.tokens, *(directive.tokens for directive in text.directives)):
        for before, token, after, third in zip(
            [None, *row], row, [*row[1:], None], [*row[2:], None, None]
        ):
            if token.kind == "name" and (_ASM.fullmatch(token.text) or token.text == "_Pragma"):
                found.append(finding(token.line, f"`{token.text}`"))
            elif token.text == "." and after and _RAW.fullmatch(after.text):
                is_member = before and (before.kind == "name" or before.text in (")", "]"))
                if not is_member and not (third and third.text == "="):
                    found.append(finding(token.line, f"the assembler directive .{after.text}"))
    return found


def _pinned(text: CText, content: bytes, sha256: str) -> list[LintFinding]:
    """The header with the hash that was given, and nothing in it but functions of one instruction."""
    actual = hashlib.sha256(content).hexdigest()
    if actual != sha256.lower():
        what = f"its SHA-256 is {actual}, not {sha256.lower()}"
        return [LintFinding(INTRINSIC_HASH, text.path, 1, what)]
    found = [
        LintFinding(INLINE_ASM, text.path, directive.line, "assembler in a macro or a pragma")
        for directive in text.directives
        if any(_ASM.fullmatch(t.text) for t in directive.tokens) or directive.name == "pragma"
    ]
    for statement, body in file_level(text.tokens):
        words = [token.text for token in statement]
        if body is None:
            if any(_ASM.fullmatch(word) for word in words):
                found.append(_not_one(text, statement[0], "assembler outside a function"))
            continue
        if words[0] != "static" or words[1:2] not in (["__inline__"], ["__inline"]):
            if any(_ASM.fullmatch(token.text) for token in (*statement, *body)):
                found.append(_not_one(text, statement[0], "a function that is not `static __inline__`"))
            continue
        places = [i for i, token in enumerate(body) if _ASM.fullmatch(token.text)]
        if len(places) > 1 or places and not _is_one_instruction(body[places[0] + 1 :]):
            found.append(_not_one(text, body[places[0]], "more than one plain instruction"))
    return found


def _not_one(text: CText, token: Token, what: str) -> LintFinding:
    return LintFinding(INLINE_ASM, text.path, token.line, f"{what} in the pinned header")


def _is_one_instruction(tokens: Sequence[Token]) -> bool:
    rest = list(tokens)
    while rest and rest[0].text in ("volatile", "__volatile__", "__volatile"):
        rest.pop(0)
    if not rest or rest.pop(0).text != "(":
        return False
    parts = []
    while rest and rest[0].kind == "text":
        parts.append(rest.pop(0).text[1:-1])
    return bool(_ONE_INSTRUCTION.fullmatch("".join(parts).strip()))


# Includes and types


def _header_of(directive: Directive) -> tuple[str, bool]:
    """The name in an `#include`, or "" for a macro, and whether it stands in `<>`."""
    first = directive.tokens[0] if directive.tokens else None
    if first and first.text == "<" and directive.tokens[-1].text == ">":
        return "".join(token.text for token in directive.tokens[1:-1]), True
    return (first.text[1:-1] if first and first.kind == "text" else ""), False


def _includes(text: CText, headers: Mapping[str, bytes]) -> Iterator[LintFinding]:
    """Only headers that were looked at here may be included, or those of the compilers."""
    for directive in text.directives:
        if directive.name not in ("include", "include_next", "import"):
            continue
        name, is_system = _header_of(directive)
        if directive.name != "include" or not (name in headers or is_system and name in COMPILER_HEADERS):
            what = f"#{directive.name} {name or 'of a macro'} is no header of this game"
            yield LintFinding(UNKNOWN_INCLUDE, text.path, directive.line, what)


def _plain_tags(tokens: Sequence[Token]) -> Iterator[Token]:
    for word, name, brace in zip(tokens, tokens[1:], tokens[2:]):
        if word.text in TYPE_WORDS and name.kind == "name" and brace.text == "{":
            yield name


def _types(
    text: CText, macros: Macros, stands: Stands | None, known: set[str],
    seen: dict[tuple[str, str], str],
) -> Iterator[LintFinding]:  # fmt: skip
    """Types that are defined twice. `known` are the tags that are certainly no macros."""
    given: dict[tuple[str, str], str] = {}
    for count, expanded in enumerate(expansions(text.tokens, macros, stands)):
        tokens = without_attributes(expanded)
        defined = [("tag", token) for token in tags(tokens, known)]
        defined += [("typedef", token) for token in typedefs(tokens)]
        mine: set[tuple[str, str]] = set()
        for space, token in sorted(defined, key=lambda item: item[1].line):
            key, here = (space, token.text), f"{text.path}:{token.line}"
            first = seen.get(key) or (given.get(key) if key in mine else None)
            if first:
                what = f"{space} {token.text} is defined at {first} already"
                yield LintFinding(DUPLICATE_TYPE, text.path, token.line, what)
            mine.add(key)
            given.setdefault(key, here)
    seen.update(given)
    for directive in text.directives:
        words = [token.text for token in directive.tokens]
        opens = any(
            word in TYPE_WORDS and (at + 1 == len(words) or opened(directive.tokens, at) is not None)
            for at, word in enumerate(words)
        )
        if directive.name == "define" and ("typedef" in words[1:] or opens):
            what = "a macro that defines a type, whose uses cannot be counted"
            yield LintFinding(DUPLICATE_TYPE, text.path, directive.line, what)


# Names of other files


@dataclass(frozen=True)
class Workspace:
    """The files of a game and what their headers declare, read once for all of the checks."""

    headers: Mapping[str, CText]
    sources: Mapping[str, CText]
    shared: Names
    problems: tuple[LintFinding, ...] = ()

    def included(self, name: str) -> set[str]:
        """The headers that the source file `name` includes, also by way of others."""
        found, waiting = set(), [self.sources[name]]
        while waiting:
            for directive in waiting.pop().directives:
                header, _ = _header_of(directive) if directive.name == "include" else ("", False)
                if header and header not in found:
                    found.add(header)
                    waiting += [self.headers[header]] if header in self.headers else []
        return found

    def macros(self, name: str) -> Macros:
        """The macros that the source file `name` can use."""
        return macros_of([*self._headers_of(name), self.sources[name]])

    def header_macros(self, name: str) -> Macros:
        return macros_of(self._headers_of(name))

    def _headers_of(self, name: str) -> list[CText]:
        return [self.headers[header] for header in sorted(self.included(name)) if header in self.headers]


def read_workspace(headers: Mapping[str, bytes], sources: Mapping[str, bytes]) -> Workspace:
    texts = {name: read_c(name, headers[name]) for name in sorted(headers)}
    shared, problems = Names(types=set(COMPILER_TYPES)), []
    macros = macros_of(texts.values())
    # Twice, because a declaration may use a type of a header that comes later in this order.
    for text in (*texts.values(), *texts.values()):
        try:
            for tokens in expansions(text.tokens, macros):
                shared.add(without_attributes(tokens))
        except MacroError as error:
            problems.append(LintFinding(UNREADABLE, text.path, 1, str(error)))
    read = {name: read_c(name, sources[name]) for name in sorted(sources)}
    return Workspace(texts, read, shared, tuple(problems))


def _extern_macros(files: Iterable[CText]) -> set[str]:
    """Macros that say `extern`, also by way of another macro."""
    bodies = [
        (directive.tokens[0].text, {token.text for token in directive.tokens[1:]})
        for text in files
        for directive in text.directives
        if directive.name == "define" and directive.tokens
    ]
    found = {"extern"}
    while more := {name for name, body in bodies if body & found} - found:
        found |= more
    return found


def _local_externs(
    text: CText, space: Workspace, stands: Stands | None, externs: set[str]
) -> Iterator[LintFinding]:
    rows = [text.tokens, *(d.tokens for d in text.directives if d.name == "define")]
    for token in (token for row in rows for token in row):
        if token.text in externs and token.kind == "name":
            yield LintFinding(LOCAL_EXTERN, text.path, token.line, f"`{token.text}` in a source file")
    usable = header_names(space.included(text.path) - set(space.headers))
    for tokens in expansions(text.tokens, space.macros(text.path), stands):
        for name, what in foreign_names(tokens, space.shared, usable, text.groups):
            yield LintFinding(LOCAL_EXTERN, text.path, name.line, what)


def lint_externals(unit: ObjectUnit, space: Workspace, source: str) -> tuple[LintFinding, ...]:
    """Names that the compiled file takes from other files, and that no shared header declares.
    The object has them however the source brought them about.

    GNU C makes `int x;` a common symbol, which is the `x` of another file if one defines it. So
    this may be a name of another file too, and a header must have it as well."""
    known = space.shared.functions | space.shared.variables
    known |= header_names(space.included(source) - set(space.headers))
    undefined = {s.name for s in unit.symbols if s.storage_class == "undefined" and s.name}
    foreign = {name for name in undefined - known if not is_runtime(name, unit.format_name)}
    common = {s.name for s in unit.symbols if s.storage_class == "common"} - space.shared.variables
    found = [(name, f"the object needs {name}, which no shared header declares") for name in foreign]
    found += [
        (name, f"{name} has no initial value and may be another file's, but no shared header declares it")
        for name in common
    ]
    return tuple(LintFinding(LOCAL_EXTERN, source, 0, text) for _, text in sorted(found))
