"""Rules for the C of an SH-2 game: each type is defined once, names of other files are declared in
shared headers only, and nothing is written in assembler.

One header may be the exception: `sh2_gcc_intrinsics.h`, for the few instructions that old GNU C
cannot express. Its hash is given from outside, and each of its functions may hold one instruction.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Iterable, Iterator, Mapping, NamedTuple, Sequence

from core.cleanroom import assert_clean_room_path
from formats import ObjectUnit
from matching.sh_verify import UNMAPPED, ShTu, unmapped_in
from projects.sh2_c_text import CText, Token, read_c

DUPLICATE_TYPE = "ERR_LINT_DUPLICATE_TYPE"
LOCAL_EXTERN = "ERR_LINT_LOCAL_EXTERN"
INLINE_ASM = "ERR_LINT_FORBIDDEN_INLINE_ASM"
INTRINSIC_HASH = "ERR_LINT_INTRINSIC_HASH_MISMATCH"
UNKNOWN_INCLUDE = "ERR_LINT_UNKNOWN_INCLUDE"
UNREADABLE = "ERR_LINT_UNREADABLE_SOURCE"
INTRINSICS_HEADER = "sh2_gcc_intrinsics.h"
# Headers that come with the compilers. They have built-in functions, and no code of a game.
COMPILER_HEADERS = frozenset(
    ("machine.h", "smachine.h", "umachine.h", "stddef.h", "stdarg.h", "limits.h", "float.h",
     "string.h", "stdlib.h", "math.h", "mathf.h", "setjmp.h")
)  # fmt: skip
_ASM = re.compile(r"_*asm_*")
_ASM_PRAGMAS = {"asm", "endasm", "inline_asm"}
_RAW = re.compile(r"(?:[248]?byte|word|long|short|int|ascii|asciz|data|set|org|section|align)", re.I)
_TYPE_WORDS = ("struct", "union", "enum")
_NOT_A_TYPE = {"return", "else", "case", "goto", "sizeof", "do", "if", "while", "for", "switch"}
_BASE_TYPES = {"void", "char", "short", "int", "long", "float", "double", "signed", "unsigned"}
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
    files = [(read_c(name, headers[name]), True) for name in sorted(headers)]
    files += [(read_c(name, sources[name]), False) for name in sorted(sources)]
    seen: dict[tuple[str, str], str] = {}
    macros = _extern_macros(text for text, _ in files)
    for text, is_header in files:
        path = text.path
        found += [LintFinding(UNREADABLE, path, line, what) for line, what in text.problems]
        if is_header and path == INTRINSICS_HEADER and path in pins:
            found += _pinned(text, headers[path], pins.pop(path))
        else:
            found += _assembler(text)
        found += _includes(text, headers)
        found += _types(text, seen)
        if not is_header:
            found += _local_externs(text, macros)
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
        if directive.name == "pragma" and _ASM_PRAGMAS & {word.lower() for word in words[:1]}:
            found.append(finding(directive.line, f"#pragma {words[0]}"))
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
    for statement, body in _file_level(text.tokens):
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


# Includes, types and declarations


def _includes(text: CText, headers: Mapping[str, bytes]) -> Iterator[LintFinding]:
    """Only headers that were looked at here may be included, or those of the compilers."""
    for directive in text.directives:
        if directive.name not in ("include", "include_next", "import"):
            continue
        first = directive.tokens[0] if directive.tokens else None
        name = first.text[1:-1] if first and first.kind == "text" else ""
        is_system = bool(first and first.text == "<" and directive.tokens[-1].text == ">")
        if is_system:
            name = "".join(token.text for token in directive.tokens[1:-1])
        if directive.name != "include" or not (name in headers or is_system and name in COMPILER_HEADERS):
            what = f"#{directive.name} {name or 'of a macro'} is no header of this game"
            yield LintFinding(UNKNOWN_INCLUDE, text.path, directive.line, what)


def _types(text: CText, seen: dict[tuple[str, str], str]) -> Iterator[LintFinding]:
    tokens = _without_attributes(text.tokens)
    defined = [("tag", token) for token in _tags(tokens)]
    defined += [("typedef", token) for token in _typedefs(tokens)]
    for space, token in sorted(defined, key=lambda item: item[1].line):
        here = f"{text.path}:{token.line}"
        first = seen.setdefault((space, token.text), here)
        if first is not here:
            what = f"{space} {token.text} is defined at {first} already"
            yield LintFinding(DUPLICATE_TYPE, text.path, token.line, what)
    for directive in text.directives:
        words = [token.text for token in directive.tokens]
        opens = any(
            word in _TYPE_WORDS and ("{" in words[at + 1 : at + 3] or at + 1 == len(words))
            for at, word in enumerate(words)
        )
        if directive.name == "define" and ("typedef" in words[1:] or opens):
            what = "a macro that defines a type, whose uses cannot be counted"
            yield LintFinding(DUPLICATE_TYPE, text.path, directive.line, what)


def _without_attributes(tokens: Sequence[Token]) -> list[Token]:
    """`tokens` without `__attribute__((...))`, which may stand in front of any name."""
    kept, depth, is_attribute = [], 0, False
    for token in tokens:
        if token.text in ("__attribute__", "__attribute"):
            is_attribute, depth = True, 0
        elif is_attribute:
            depth += (token.text == "(") - (token.text == ")")
            is_attribute = depth > 0
        else:
            kept.append(token)
    return kept


def _tags(tokens: Sequence[Token]) -> Iterator[Token]:
    for word, name, brace in zip(tokens, tokens[1:], tokens[2:]):
        if word.text in _TYPE_WORDS and name.kind == "name" and brace.text == "{":
            yield name


def _typedefs(tokens: Sequence[Token]) -> Iterator[Token]:
    for at, token in enumerate(tokens):
        if token.text != "typedef":
            continue
        depth, declarator = 0, []
        for part in tokens[at + 1 :]:
            depth += part.text in ("(", "[", "{")
            if depth == 0 and part.text in (",", ";"):
                if name := _declared(declarator):
                    yield name
                declarator = []
                if part.text == ";":
                    break
            else:
                declarator.append(part)
            depth -= part.text in (")", "]", "}")


def _declared(tokens: Sequence[Token]) -> Token | None:
    """The name that a declarator gives: `x` in `int x[2]`, `int (*x)(int)` and `T *const x`."""
    plain, depth = [], 0
    for token in tokens:
        depth += token.text == "{"
        if not depth:
            plain.append(token)
        depth -= token.text == "}"
    name = None
    for token, after in zip(plain, [*plain[1:], None]):
        if token.kind == "name":
            name = token
        elif token.text == "[" or token.text == "(" and not (after and after.text in ("*", "(")):
            return name
        elif token.text == ")" and name is not None:
            return name
        elif token.text == "(":
            name = None
    return name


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


def _local_externs(text: CText, macros: set[str]) -> Iterator[LintFinding]:
    rows = [text.tokens, *(d.tokens for d in text.directives if d.name == "define")]
    for token in (token for row in rows for token in row):
        if token.text in macros and token.kind == "name":
            yield LintFinding(LOCAL_EXTERN, text.path, token.line, f"`{token.text}` in a source file")
    parts = _file_level(_without_attributes(text.tokens))
    own = {name.text for head, body in parts if body is not None if (name := _called(head))}
    for statement, body in parts:
        name = _called(statement)
        is_prototype = name and body is None and statement[-1].text == ")"
        if is_prototype and name.text not in own and statement[0].text != "typedef":
            what = f"{name.text} is declared here, but defined in another file"
            yield LintFinding(LOCAL_EXTERN, text.path, name.line, what)
        plain = [t for t in body or () if t.text != "*"]
        for first, second, third in zip(plain, plain[1:], plain[2:]):
            if first.kind != "name" or second.kind != "name" or third.text != "(":
                continue
            is_product = first.text not in _BASE_TYPES and _has_star(body or (), first)
            if first.text not in _NOT_A_TYPE and second.text not in own and not is_product:
                what = f"{second.text} is declared inside a function"
                yield LintFinding(LOCAL_EXTERN, text.path, second.line, what)


def _has_star(body: Sequence[Token], token: Token) -> bool:
    """Whether a `*` follows `token`: `a * f(b)` multiplies, and `int *f(int)` declares."""
    return any(this is token and after.text == "*" for this, after in zip(body, body[1:]))


def _called(statement: Sequence[Token]) -> Token | None:
    """The function that a statement at file level declares or defines: the name before the first
    parenthesis, unless a value is given before that."""
    for token, after, third in zip(statement, statement[1:], [*statement[2:], None]):
        if token.text == "=":
            return None
        if token.kind == "name" and after.text == "(" and not (third and third.text == "*"):
            return token
    return None


def _file_level(tokens: Sequence[Token]) -> list[tuple[list[Token], list[Token] | None]]:
    """Each statement outside functions without its `;`, and each function with its body."""
    found: list[tuple[list[Token], list[Token] | None]] = []
    statement, head, body, depth = [], [], [], 0
    for token in tokens:
        if depth:
            depth += (token.text == "{") - (token.text == "}")
            body.append(token)
            if depth == 0 and _called(head) and head[-1].text != "=":
                found.append((head, body))
                statement = []
            elif depth == 0:
                statement = [*head, *body]  # a type or an initial value; its `;` follows
        elif token.text == "{":
            head, body, depth = statement, [token], 1
            if not statement:  # K&R: the types of the parameters stood between, each with a `;`
                named = [at for at, (part, block) in enumerate(found) if block is None and _called(part)]
                if named:
                    head = found[named[-1]][0]
                    del found[named[-1] :]
        elif token.text == ";":
            found += [(statement, None)] if statement else []
            statement = []
        else:
            statement.append(token)
    return [*found, (statement, None)] if statement else found
