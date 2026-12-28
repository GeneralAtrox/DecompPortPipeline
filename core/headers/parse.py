"""Read C and C++ headers: conditions, macros and the declarations at file level.

This is no compiler front end. It knows how declarations are laid out, which is enough to cut a
header into pieces. Whether the pieces were put together right is proven later by a real compiler
(`core.lean_proof`). Comments, inactive code and directives become blanks of the same length, so an
offset in the result is also an offset in the file.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Callable, Iterator

_QUOTED = r'"(?:\\.|[^"\\\n])*"' + r"|'(?:\\.|[^'\\\n])*'"
_COMMENT = re.compile(rf"//(?:\\\n|[^\n])*|/\*.*?\*/|{_QUOTED}", re.DOTALL)
_DIRECTIVE = re.compile(r"^[ \t]*#[ \t]*(\w+)((?:\\\n|[^\n])*)", re.MULTILINE)
_VISIBLE = re.compile(r"[^\n]")
# Stands in the code where a file is included, or where a directive is that nobody knows. A blank for
# every other purpose.
UNREAD = "\x1f"
_KNOWN = frozenset(
    "if ifdef ifndef elif else endif define undef pragma line error warning ident".split()
)
_DEFINE = re.compile(r"\s*(\w+)(\([^)]*\))?(.*)", re.DOTALL)
_STOP = re.compile(rf"[;{{}}]|{_QUOTED}")
_BRACE = re.compile(rf"[{{}}]|{_QUOTED}")
_ATTRIBUTE = r"(?:__declspec\s*\([^()]*(?:\([^()]*\))?[^()]*\)\s*|__attribute__\s*\(\(.*?\)\)\s*)*"
_EXPORT = r"(?:[A-Z][A-Z0-9_]+\s+(?=\w))?"  # a macro such as `ENGINE_API`
_TYPE_HEAD = re.compile(
    r"\s*(?P<template>template\s*<.*?>\s*(?=class|struct|union))?(?P<typedef>typedef\s+)?"
    r"(?:(?:static|const|extern|volatile)\s+)*"
    rf"(?P<key>class|struct|union|enum)\b\s*{_ATTRIBUTE}{_EXPORT}(?P<name>\w+)?\s*(?P<bases>:[^:].*)?\s*",
    re.DOTALL,
)
_FORWARD = re.compile(
    r"\s*(?P<template>template\s*<.*>\s*)?(?P<key>class|struct|union|enum)\s+"
    rf"{_EXPORT}(?P<name>\w+)\s*",
    re.DOTALL,
)
_CONSTANT = re.compile(r"\s*(?:(?:static|extern)\s+)*const\s+[\w\s]*?\b(\w+)\s*=\s*(.+)", re.DOTALL)
# A macro on a line of its own, such as one for `extern "C" {`.
_LONE_MACRO = re.compile(r"\s*[A-Z_][A-Z0-9_]+[ \t]*\n(?=\s*(?:typedef|template|class|struct|union|enum)\b)")
_TOKEN = re.compile(
    r"\s*(0[xX][0-9A-Fa-f]+|\d+|'(?:\\.|[^'\\])+'|[A-Za-z_]\w*(?:\s*::\s*\w+)*"
    r"|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%<>()!~&|^?:])[uUlL]*"
)
_LEVELS = (("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="), ("<", ">", "<=", ">="),
           ("<<", ">>"), ("+", "-"), ("*", "/", "%"))  # fmt: skip
Lookup = Callable[[str], int | None]


class ConstantError(ValueError):
    """An expression that is not a constant that can be worked out here."""


def blank(text: str) -> str:
    return _VISIBLE.sub(" ", text)


@lru_cache(maxsize=16384)  # the trees of all builds share the headers
def without_comments(text: str) -> str:
    return _COMMENT.sub(lambda m: m[0] if m[0][0] in "\"'" else blank(m[0]), text)


def squeeze(text: str) -> str:
    """One line, with single blanks."""
    return re.sub(r"\s+", " ", text.replace("\\\n", " ")).strip()


def evaluate(text: str, lookup: Lookup) -> int:
    """An integer constant expression; `lookup` gives the value of a name."""
    tokens, at = [], 0
    text = text.replace("\\\n", " ").rstrip()
    while at < len(text):
        match = _TOKEN.match(text, at)
        if not match:
            raise ConstantError(text)
        tokens.append(match[1])
        at = match.end()
    tokens.reverse()

    def primary() -> int:
        token = tokens.pop() if tokens else ""
        if token in ("-", "+", "!", "~"):
            value = primary()
            return {"-": -value, "+": value, "!": int(not value), "~": ~value}[token]
        if token == "(":
            value = ternary()
            if not tokens or tokens.pop() != ")":
                raise ConstantError(text)
            return value
        if token[:1].isdigit():
            is_octal = len(token) > 1 and token[0] == "0" and token.isdigit()
            return int(token, 8 if is_octal else 0)
        if token[:1] == "'":
            inner = token[1:-1].encode("latin-1", "replace").decode("unicode_escape")
            return int.from_bytes(inner.encode("latin-1", "replace"), "big")
        value = lookup(re.sub(r"\s+", "", token)) if re.match(r"[A-Za-z_]", token) else None
        if value is None:
            raise ConstantError(f"{token!r} in {text!r}")
        return value

    def binary(level: int) -> int:
        if level == len(_LEVELS):
            return primary()
        left = binary(level + 1)
        while tokens and tokens[-1] in _LEVELS[level]:
            left = _apply(tokens.pop(), left, binary(level + 1))
        return left

    def ternary() -> int:
        value = binary(0)
        if tokens and tokens[-1] == "?":
            tokens.pop()
            yes = ternary()
            if not tokens or tokens.pop() != ":":
                raise ConstantError(text)
            no = ternary()
            return yes if value else no
        return value

    value = ternary()
    if tokens:
        raise ConstantError(text)
    return value


def _apply(operator: str, a: int, b: int) -> int:
    if operator in ("/", "%"):
        if not b:
            raise ConstantError("division by zero")
        quotient = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
        return quotient if operator == "/" else a - b * quotient
    if operator in ("<<", ">>"):
        if not 0 <= b < 64:
            raise ConstantError("shift out of range")
        return a << b if operator == "<<" else a >> b
    return int({
        "||": bool(a or b), "&&": bool(a and b), "|": a | b, "^": a ^ b, "&": a & b, "==": a == b,
        "!=": a != b, "<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b, "+": a + b, "-": a - b,
        "*": a * b,
    }[operator])  # fmt: skip


# --- directives -------------------------------------------------------------------------------


@dataclass(frozen=True)
class Macro:
    name: str
    params: tuple[str, ...] | None  # None: used without parentheses
    body: str

    def expand(self, arguments: list[str]) -> str:
        if self.params is None:
            return self.body
        given = dict(zip(self.params, arguments + [""] * len(self.params)))
        text = re.sub(r"#\s*(\w+)(?<!##)", lambda m: f'"{given[m[1]]}"' if m[1] in given
                      and m.string[max(0, m.start() - 1)] != "#" else m[0], self.body)  # fmt: skip
        text = re.sub(r"\b\w+\b", lambda m: given.get(m[0], m[0]), text)
        return re.sub(r"\s*##\s*", "", text)


@dataclass
class SourceText:
    """A file's active code, with the macros that it defines and the files that it includes.
    `packs` has the value of `#pragma pack` from each offset on; None is the default."""

    code: str
    macros: dict[str, Macro]
    includes: list[str]
    packs: list[tuple[int, int | None]]

    def pack_at(self, offset: int) -> int | None:
        found = [value for at, value in self.packs if at <= offset]
        return found[-1] if found else None


def preprocess(
    raw: str, defines: dict[str, Macro], global_value: Lookup,
    in_doubt: Callable[[str], bool] = lambda name: False,
) -> SourceText:  # fmt: skip
    """`global_value` knows macros of other files. They count in `#if` only: whether another file
    was included before is not known, so for `#ifdef` they are not defined. Every branch is active
    whose condition holds a name that is `in_doubt`."""
    text = without_comments(raw)
    macros, own, includes = dict(defines), {}, []
    packs, pack_stack, pack = [], [], None
    pieces, at = [], 0
    stack: list[tuple[bool, bool, bool]] = []  # active outside, a branch was taken, in doubt
    active = True

    def value(name: str) -> int | None:
        macro = macros.get(name)
        if macro is None:
            found = global_value(name)
            return 0 if found is None else found
        if macro.params is not None:
            return None
        return evaluate(macro.body, lambda n: None if n == name else value(n))

    def holds(condition: str) -> bool:
        text = re.sub(r"defined\s*(?:\(\s*(\w+)\s*\)|(\w+))",
                      lambda m: f" {int((m[1] or m[2]) in macros)} ", condition)  # fmt: skip
        try:
            return bool(evaluate(text, value))
        except ConstantError:
            return False

    for match in _DIRECTIVE.finditer(text):
        before = text[at : match.start()]
        at, (name, rest) = match.end(), match.groups()
        mark = UNREAD if active and name not in _KNOWN else ""
        pieces += (before if active else blank(before), mark + blank(match[0])[len(mark) :])
        if name in ("if", "ifdef", "ifndef"):
            word = (rest.split() or [""])[0]
            taken = active and (holds(rest) if name == "if" else (word in macros) == (name[2] == "d"))
            doubt = active and any(map(in_doubt, re.findall(r"[A-Za-z_]\w*", rest)))
            stack.append((active, taken, doubt))
            active = taken or doubt
        elif name in ("elif", "else") and stack:
            outside, done, doubt = stack[-1]
            active = outside and (doubt or not done and (name == "else" or holds(rest)))
            stack[-1] = outside, done or active, doubt
        elif name == "endif" and stack:
            active = stack.pop()[0]
        elif not active:
            continue
        elif name == "define" and (found := _DEFINE.match(rest)):
            params = found[2]
            split = tuple(p.strip() for p in params[1:-1].split(",") if p.strip()) if params else None
            macros[found[1]] = own[found[1]] = Macro(found[1], split, squeeze(found[3]))
        elif name == "undef":
            macros.pop(rest.strip(), None)
        elif name == "include":
            includes.append(squeeze(rest))
        elif name == "pragma" and (found := re.match(r"\s*pack\s*\(([^)]*)\)", rest)):
            words = [word.strip() for word in found[1].split(",")]
            if "push" in words:
                pack_stack.append(pack)
            elif "pop" in words:
                pack = pack_stack.pop() if pack_stack else None
            numbers = [int(word) for word in words if word.isdigit()]
            if numbers or words == [""]:
                pack = numbers[0] if numbers else None
            packs.append((at, pack))
    pieces.append(text[at:] if active else blank(text[at:]))
    return SourceText("".join(pieces), own, includes, packs)


# --- declarations -----------------------------------------------------------------------------


@dataclass(eq=False)
class Decl:
    """A declaration at file level or a type inside a class. `body` is the offsets between the
    braces in `text`, the code that holds it. `names` are all names that it gives to the type."""

    kind: str  # `type`, `enum`, `typedef`, `forward`, `constant`
    names: tuple[str, ...]
    text: str = field(repr=False)
    start: int = 0
    end: int = 0
    key: str = ""
    template: str = ""
    bases: str = ""
    body: tuple[int, int] = (0, 0)
    tail: str = ""  # what stands between the closing brace and the semicolon
    is_typedef: bool = False
    pack: int | None = None
    file: str = ""
    namespace: str = ""

    @property
    def qualified(self) -> str:
        return f"{self.namespace}::{self.name}" if self.namespace else self.name

    def in_namespace(self, text: str) -> str:
        """`text`, which declares this, where the declaration has to stand."""
        for name in reversed(self.namespace.split("::") if self.namespace else ()):
            text = f"namespace {name} {{ {text} }}"
        return text

    @property
    def name(self) -> str:
        return self.names[0] if self.names else ""

    @property
    def inner(self) -> str:
        return self.text[slice(*self.body)]

    @property
    def source(self) -> str:
        return self.text[self.start : self.end]


def closing_brace(text: str, opening: int) -> int:
    depth = 0
    for match in _BRACE.finditer(text, opening):
        if match[0] == "{":
            depth += 1
        elif match[0] == "}":
            depth -= 1
            if not depth:
                return match.start()
    return len(text)


def declarator_names(text: str) -> list[str]:
    """The names that `*a, b[2], (*c)(int)` declares."""
    names = []
    for part in split_commas(text):
        pointer = re.search(
            r"\(\s*(?:__(?:cdecl|stdcall|fastcall|thiscall)\s*|[\w:]+\s+)*"
            r"(?:\w+\s*::\s*)?[*&]\s*(?:const\s+)?(\w+)",
            part,
        )
        plain = re.search(r"(\w+)\s*(?:\[[^\]]*\]\s*)*(?::[^:].*)?(?:=.*)?$", part.strip(), re.DOTALL)
        if found := pointer or plain:
            names.append(found[1])
    return names


def split_commas(text: str) -> list[str]:
    parts, depth, start = [], 0, 0
    for at, char in enumerate(text.replace("<<", "  ")):  # a shift opens no template arguments
        if char in "([{<":
            depth += 1
        elif char in ")]}>":
            depth = max(depth - 1, 0)
        elif char == "," and not depth:
            parts.append(text[start:at])
            start = at + 1
    return [part for part in (*parts, text[start:]) if part.strip()]


def type_at(text: str, start: int, opening: int) -> Decl | None:
    """The class, union or enum whose brace is at `opening`; None if the brace is something else."""
    head = _TYPE_HEAD.fullmatch(text, start, opening)
    if not head or "(" in (head["bases"] or ""):
        return None
    close = closing_brace(text, opening)
    end = text.find(";", close)
    end = len(text) if end < 0 else end
    tail = squeeze(text[close + 1 : end])
    names = [head["name"]] if head["name"] else []
    if head["typedef"]:
        names += [n for n in declarator_names(tail) if n not in names]
    return Decl(
        "enum" if head["key"] == "enum" else "type", tuple(names), text, start, end + 1,
        head["key"], squeeze(head["template"] or ""), squeeze(head["bases"] or "")[1:].strip(),
        (opening + 1, close), tail, bool(head["typedef"]),
    )  # fmt: skip


def declarations(text: str) -> Iterator[Decl]:
    """What stands at file level, also inside `extern "C"` and namespaces. Functions and variables
    are left out, except constants with a value."""
    start = at = 0
    around: list[str] = []  # names of the scopes that are open
    while match := _STOP.search(text, at):
        if lone := _LONE_MACRO.match(text, start):
            start = lone.end()
        at, char = match.end(), match[0]
        if char == "}":
            start = at
            around = around[:-1]
        elif char == ";":
            if found := _statement(text, start, match.start()):
                found.namespace = "::".join(filter(None, around))
                yield found
            start = at
        elif char == "{":
            head = text[start : match.start()]
            if scope := re.fullmatch(r'\s*(?:extern\s*"C(?:\+\+)?"|namespace\s*(\w*))\s*', head):
                around.append(scope[1] or "")
                start = at
            elif found := type_at(text, start, match.start()):
                found.namespace = "::".join(filter(None, around))
                yield found
                start = at = found.end
            else:  # a function, or the values of a variable
                at = closing_brace(text, match.start()) + 1
                if "=" not in head:
                    start = at


def _statement(text: str, start: int, end: int) -> Decl | None:
    code = text[start:end]
    if re.match(r"\s*typedef\b", code):
        names = declarator_names(re.sub(r"^\s*typedef\b", "", code))
        return Decl("typedef", tuple(names), text, start, end + 1)
    if found := _FORWARD.fullmatch(code):
        template = squeeze(found["template"] or "")
        return Decl("forward", (found["name"],), text, start, end + 1, found["key"], template)
    if found := _CONSTANT.fullmatch(code):
        return Decl("constant", (found[1],), text, start, end + 1, tail=squeeze(found[2]))
    return None
