"""The prototype of a starter: what the frozen headers declare of the function, else what its mangled
name says of it.

A decompiler types everything as `uint32_t`, and in C++ that is another function: it is declared in no
class, or it is an overload with another symbol. The headers come first, since their spelling, such as
`bool32_t`, is what compiles. Which overload is meant the symbol decides, as `core.overloads` reads it.
If two may be meant, neither is taken.
"""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, replace
from typing import NamedTuple

from core.header_members import KEYWORDS, Member, _closing, _parameters_at, members
from core.header_parse import Decl, declarations, split_commas, squeeze, without_comments
from core.overloads import Target
from core.symbol_scopes import _Unreadable
from core.symbol_types import Signature, Type, _Typed, symbol_signature
from core.unit_text import Body, bodies, marked, readable, words
from symbols.neutral_names import neutral_name

_NOT_OUTSIDE = re.compile(  # what a definition outside of its class or header does not repeat
    r"\bextern\s*\"[^\"]*\"\s*|\b(?:virtual|static|explicit|friend|extern|inline|__inline|__forceinline)\b\s*"
    r"|\b__declspec\s*\((?:[^()]|\([^()]*\))*\)\s*|\bDP_V\w*\s*\([^()]*\)\s*|\b(?:public|protected|private)\s*:(?!:)"
)
_OWN_NAME = re.compile(r"((?:\w+\s*::\s*)*(?:operator\b.*|(?:~\s*)?\w+))\s*$")
_BEHIND = re.compile(r"\s*((?:\b(?:const|volatile)\b\s*|\bthrow\s*\([^()]*\)\s*)*)")
_CALLING = re.compile(r"\b(?:__?(?:cdecl|stdcall|fastcall|thiscall)|WINAPI|CALLBACK|APIENTRY)\b\s*")
_INNER_NAME = re.compile(  # the name in `(*const name)(int)`, or in `(*(*name)(int))(int)`
    r"(?:\(\s*(?:(?:_\w+|WINAPI|CALLBACK|APIENTRY|\w+\s*::)\s*)*(?:[*&]\s*(?:(?:const|volatile)\b\s*)*)+)+"
    r"([A-Za-z_]\w*)?"
)
_FUNCTION_NAME = re.compile(r"(.*[\w\s*&>])\b([A-Za-z_]\w*)\s*(\([^()]*\))")  # a parameter `int name(int)`
_ARRAY = re.compile(r"(?:\s*\[[^\]]*\])+\s*$")
_WORD = re.compile(r"[A-Za-z_]\w*(?:\s*::\s*\w+)*|\S")
_KEYS = frozenset("const volatile struct class union enum typename".split())
_DIRECTIVE = re.compile(r"^[ \t]*#(?:\\\n|[^\n])*", re.MULTILINE)
_ALLOCATING = ("new", "delete", "new[]", "delete[]")  # operators that are words
_ONLY_IN_DECLSPEC = frozenset("align novtable dllimport dllexport naked defined".split())  # else plain names
_CUT = "…"  # opens the line of a lean header that says how much of it is missing
_CALLED = {"C": "", "E": "", "A": "__cdecl", "G": "__stdcall", "I": "__fastcall"}
_MADE = ("??_G", "??_E")  # destructors that the compiler makes, once the written one is there


@dataclass(frozen=True)
class Parameter:
    """`before` and `after` its name; `kind` is its type in the symbol, None where that says nothing."""

    before: str
    name: str = ""
    after: str = ""
    kind: Type = None

    @property
    def text(self) -> str:
        sign = "" if not self.name or self.before.endswith(("*", "&", "(", " ")) else " "
        sign = " " if self.name and re.search(r"[\w>][*&]+$", self.before) and "(" not in self.before else sign
        return f"{self.before}{sign}{self.name}{self.after}"


@dataclass(frozen=True)
class Prototype:
    """`name` has its scopes. `is_member` says that there is a `this`, `gives_enum` that the symbol's
    result is an enumeration, which no number turns into by itself, and `gives_object` that it is a
    class: the caller then has a place for it, whose address comes ahead of the parameters. `calling` is
    how it is called, where that has to be written: `result` is a type and nothing else. `has_registers`
    says that it takes its first words in `ecx` and `edx`, `this` among them."""

    result: str
    name: str
    parameters: tuple[Parameter, ...]
    behind: str = ""
    is_member: bool = False
    gives_enum: bool = False
    gives_object: bool = False
    origin: str = "the headers"
    calling: str = ""
    has_registers: bool = False

    @property
    def head(self) -> str:
        listed = ", ".join(one.text for one in self.parameters)
        return " ".join(filter(None, (self.result, self.calling, f"{self.name}({listed})", self.behind)))


def is_operator(method: str) -> bool:
    """Whether the last part of a readable name, such as `new[]` or `+`, is that of an operator."""
    return method in _ALLOCATING or not method.strip("~").isidentifier()


def name_pattern(method: str) -> str:
    """The name of a function up to its `(`, that of an operator with the word ahead of it."""
    if not is_operator(method):
        return rf"\b{re.escape(method)}\s*\("
    signs = r"\s*".join(map(re.escape, re.findall(r"\w+|\W", method)))
    return rf"\boperator\s*{signs}\s*\("


# --- the headers ------------------------------------------------------------------------------


def _classes(found: Iterator[Decl], around: str = "") -> Iterator[tuple[str, Decl]]:
    """Every class with its full name, those inside another as well."""
    for decl in found:
        if decl.kind != "type" or decl.template or not decl.name:
            continue
        name = "::".join(filter(None, (around, decl.qualified)))
        yield name, decl
        yield from _classes((m.decl for m in members(decl.inner, decl.key, lambda _: None) if m.decl), name)


def _in_class(text: str, scope: str, method: str) -> tuple[list[tuple[Body, str]], frozenset[str]]:
    """The class's functions of a name, each with its declaration, and the types inside the class."""
    for name, decl in _classes(declarations(text)):
        if name == scope:
            break
    else:
        return [], frozenset()
    head, found, inner = words(f"{decl.key} {decl.name}"), [], set()
    for one in members(decl.inner, decl.key, lambda _: None):
        if one.kind == "method" and _is_called(one, method):
            found.append((Body(head, words(f"{one.text};")), one.text))
        elif one.kind in ("type", "typedef", "forward"):
            inner |= {*one.names, *((one.decl.names) if one.decl else ())}
    return found, frozenset(filter(None, inner))


def _is_called(one: Member, method: str) -> bool:
    return one.name == method or is_operator(method) and re.match(r"operator\b", one.name) is not None


def _at_file_level(text: str, name: str) -> list[tuple[Body, str]]:
    """The declarations of a free function, each text once."""
    if not (codes := marked(((True, text.encode("utf-8")),))):
        return []
    found, named = {}, re.compile(rf"(?<![\w:~.])(?<!->){name_pattern(name)}")
    for body, start, end in bodies(codes[0], has_statements=True):
        if (not body.scopes or body.scopes.startswith("extern")) and named.search(body.text):
            shown = squeeze(readable(codes[0][start:end].translate({1: " ", 2: " "})))
            found.setdefault(body._replace(text=body.text.partition("{")[0].rstrip("; ") + ";"), shown)
    return list(found.items())


def _parameter(text: str, kind: Type = None) -> Parameter:
    """One of a list, without its default value."""
    text = squeeze(re.sub(r"=.*$", "", text, flags=re.DOTALL))
    if text == "...":
        return Parameter(text)
    if inner := _INNER_NAME.search(text):
        name = inner[1] if inner[1] and inner[1] not in KEYWORDS else ""
        at = inner.end() - len(inner[1] or "")
        return Parameter(text[:at], name, text[at + len(name) :], kind)
    if (named := _FUNCTION_NAME.fullmatch(text)) and named[2] not in KEYWORDS:
        if not set(_WORD.findall(named[1])) <= _KEYS:
            return Parameter(named[1].rstrip(), named[2], named[3], kind)
    lengths = _ARRAY.search(text)
    after = lengths[0].strip() if lengths else ""
    core = text[: lengths.start()] if lengths else text
    parts = _WORD.findall(core)
    is_named = len(parts) > 1 and re.fullmatch(r"\w+", parts[-1]) and parts[-1] not in KEYWORDS
    if is_named and not set(parts[:-1]) <= _KEYS:
        return Parameter(core[: core.rindex(parts[-1])].rstrip(), parts[-1], after, kind)
    return Parameter(core.rstrip(), "", after, kind)


def parameter_list(text: str) -> list[Parameter]:
    """What stands between the parentheses of a function's head."""
    parts = split_commas(text)
    return [] if [part.strip() for part in parts] == ["void"] else [_parameter(part) for part in parts]


def _path_of(one: Type) -> tuple[str, ...]:
    """The scopes and the name of the class or the enumeration that a type leads to, or nothing."""
    while isinstance(one, tuple) and one[0] in ("A", "P", "Q", "R"):
        one = one[-1]
    is_plain = isinstance(one, tuple) and one[0] == "C" and all(name and given is None for name, given in one[1])
    return tuple(name for name, _ in one[1]) if is_plain else ()


def _of_declaration(text: str, display: str, inner: frozenset[str], meant: Signature | None) -> Prototype | None:
    """The declaration as the head of a definition outside of the class."""
    scope, _, method = display.rpartition("::")
    is_static = method in _ALLOCATING or bool(re.search(r"\bstatic\b", text.partition("(")[0]))
    if text.startswith("template") or text.count("(") < 1:
        return None
    opening = _parameters_at(text)
    closing = _closing(text, opening)
    before = squeeze(_NOT_OUTSIDE.sub("", text[:opening]))
    own = _OWN_NAME.search(before)
    if not own or "(" in before[: own.start()] or closing >= len(text):
        return None  # such as a function that returns a pointer to a function
    result = before[: own.start()].strip()
    calling = "" if not (called := _CALLING.search(result)) or "thiscall" in called[0] else called[0].strip()
    result = squeeze(_CALLING.sub("", result))
    places = {name: f"{scope}::{name}" for name in inner}  # what only the class knows by its bare name
    if path := _path_of(meant.result if meant else None):  # the symbol knows those of its bases as well
        places[path[-1]] = "::".join(path)
    if places and result:
        names = "|".join(map(re.escape, sorted(places)))
        result = re.sub(rf"(?<![\w:])(?<!:: )({names})\b", lambda match: places[match[1]], result)
    parameters = parameter_list(text[opening + 1 : closing])
    kinds = meant.parameters if meant and meant.parameters is not None else ()
    if len(kinds) == len(parameters):
        parameters = [replace(one, kind=kind) for one, kind in zip(parameters, kinds)]
    name = re.sub(r"\s*::\s*|~\s+", lambda m: m[0].strip(), own[1]).rpartition("::")[2]
    return Prototype(
        result, f"{scope}::{name}" if scope else name, tuple(parameters),
        squeeze(_BEHIND.match(text, closing + 1)[1]), bool(scope) and not is_static, calling=calling,
    )  # fmt: skip


def _whole(lines: Sequence[str]) -> str:
    """The header without what its lines only tell; a class that was cut is closed."""
    text = without_comments("\n".join(line for line in lines if not line.lstrip().startswith(_CUT)))
    text = _DIRECTIVE.sub("", text)  # with the lines that a `\\` adds to it
    return text + "\n};" * max(text.count("{") - text.count("}"), 0)


def _declared(symbol: str, display: str, lines: Sequence[str]) -> Prototype | None:
    text = _whole(lines)
    scope, _, method = display.rpartition("::")
    if not is_operator(method) and method.strip("~") not in text:
        return None
    found, inner = _in_class(text, scope, method) if scope else (_at_file_level(text, method), frozenset())
    if not found:
        return None
    is_msvc = symbol.startswith("?")
    target = Target(symbol.lstrip("."), ((True, text.encode("utf-8")),))
    body = target.among(body for body, _ in found)
    if body is None:
        return None
    prototype = _of_declaration(dict(found)[body], display, inner, symbol_signature(symbol.lstrip(".")))
    if prototype and is_msvc and (shape := shape_of(symbol)):
        if scope and prototype.is_member != shape.is_member:  # no other overload may differ in that alone
            return None
        prototype = replace(
            prototype, gives_enum=shape.gives_enum, gives_object=shape.gives_object,
            has_registers=shape.code == "I",
        )  # fmt: skip
    return prototype


# --- the symbol -------------------------------------------------------------------------------


class Shape(NamedTuple):
    """`code` is how the function is called: `A` __cdecl, `E` __thiscall, `G` __stdcall, `I` __fastcall."""

    is_member: bool  # it has a `this`
    code: str
    gives_enum: bool
    gives_object: bool

    @property
    def has_this_on_stack(self) -> bool:
        """Then `this` is the first word there, ahead of the place for an object that is given back."""
        return self.is_member and self.code in ("A", "G")


def shape_of(symbol: str) -> Shape | None:
    """What an MSVC name says of its function beside the types. None if that can't be read."""
    reader = _Typed(symbol)
    try:
        names = reader.name().path
        kind = reader._next()
        if not "A" <= kind <= "Y" or kind < "Y" and (ord(kind) - ord("A")) % 8 > 5:
            return None
        is_member = kind < "Y" and (ord(kind) - ord("A")) % 8 not in (2, 3)
        if is_member:
            reader._skip_wide()
            reader._qualifiers()
        code = reader._next()
    except (_Unreadable, RecursionError):
        return None
    if code not in _CALLED or not names:
        return None
    result = symbol[reader.at :]
    return Shape(is_member, code, result.startswith(("W", "?AW")), re.match(r"\?[AB][TUV]", result) is not None)


def _spelled(one: Type, inner: str = "") -> str:
    """A type of a symbol as C++ writes it around `inner`. ValueError if some of it is not known."""
    if isinstance(one, str):
        word = {"long long": "__int64", "unsigned long long": "unsigned __int64"}.get(one, one)
        return f"{word} {inner}" if inner[:1].isidentifier() else word + inner
    match one:
        case ("P" | "R" as code, held):
            sign = "*" if code == "P" else "&"
            text = f"{sign} {inner}" if inner[:1].isalpha() or inner[:1] == "_" else sign + inner
            core = held[2] if held and held[0] == "Q" else held
            return _spelled(held, f"({sign}{inner})" if core and core[0] in ("A", "F") else text)
        case ("Q", said, held):
            core = held[0] if not isinstance(held, str) else ""
            return _spelled(held, f" {said} {inner}".rstrip()) if core == "P" else f"{said} {_spelled(held, inner)}"
        case ("A", length, held):
            return _spelled(held, f"{inner}[{'' if length is None else length}]")
        case ("F", result, taken):
            return _spelled(result, f"{inner}({', '.join(map(_spelled, taken))})")
        case ("C", names) if all(name and arguments is None for name, arguments in names):
            return _spelled("::".join(name for name, _ in names), inner)
    raise ValueError(f"no words for {one!r}")


def _of_symbol(symbol: str, display: str) -> Prototype | None:
    meant, shape = symbol_signature(symbol), shape_of(symbol)
    if meant is None or shape is None or meant.parameters is None or "operator" in display:
        return None
    if re.search(r"[P-S]6[^A]|[P-S]8", symbol):  # how such a function is called is not in its type
        return None
    scopes, _, own = display.rpartition("::")
    is_special = bool(scopes) and own.strip("~") == scopes.rpartition("::")[2]
    is_word = own.isidentifier() and own not in KEYWORDS - _ONLY_IN_DECLSPEC
    if not is_special and (meant.result is None or not is_word and own not in _ALLOCATING):
        return None
    try:
        parameters = [_parameter(_spelled(kind), kind) for kind in meant.parameters]
        result = "" if is_special else _spelled(meant.result)
    except (TypeError, ValueError):
        return None
    if "(" in result:  # a pointer to a function or an array stands around the name, not ahead of it
        return None
    is_default = "..." in meant.parameters or shape.code == "A" and not shape.is_member
    name = f"operator {own}" if own in _ALLOCATING else own
    return Prototype(
        result, f"{scopes}::{name}" if scopes else name, tuple(parameters), " ".join(sorted(meant.cv)),
        shape.is_member, shape.gives_enum, shape.gives_object, "the symbol",
        "" if is_default else _CALLED[shape.code], shape.code == "I",
    )  # fmt: skip


def prototype_of(symbol: str, display: str, lines: Sequence[str] = ()) -> Prototype | None:
    """The head that a definition of the function has, `display` being its readable name. None if
    neither the headers nor the symbol tell it for sure."""
    if not re.fullmatch(r"(?:\w+::)*(?:~?\w+|\W+|new\[\]|delete\[\])", display) or neutral_name(symbol) is None:
        return None
    if symbol.startswith(_MADE):
        return Prototype("", display, (), "", True, origin="the symbol")
    if lines and (found := _declared(symbol, display, lines)):
        return found
    return _of_symbol(symbol, display) if symbol.startswith("?") else None
