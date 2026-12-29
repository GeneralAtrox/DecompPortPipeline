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

from core.headers.free_declarations import expanded_specifiers, specifier_macros
from core.headers.members import KEYWORDS, Member, members
from core.headers.parse import Decl, declarations, squeeze, without_comments
from core.cxx.overloads import Target
from core.cxx.symbol_scopes import _Unreadable
from core.cxx.symbol_types import Signature, Type, _Typed, symbol_signature
from core.cxx.unit_text import Body, bodies, marked, readable, words
from matching.starter.declarator import Parameter, is_conversion, parameter_list, read_head, read_parameter
from matching.starter.itanium_cw import inferred_prototype
from matching.starter.names import convention_in, is_mangled_operator, spelled
from symbols.neutral_names import CONVERSION, neutral_name, split_name, written_name

_DIRECTIVE = re.compile(r"^[ \t]*#(?:\\\n|[^\n])*", re.MULTILINE)
_ALLOCATING = tuple(f"operator {one}" for one in ("new", "delete", "new[]", "delete[]"))  # static without a word
_PLACE_OF_NAME = "\ue000"  # around which a type of a symbol is written
_ONLY_IN_DECLSPEC = frozenset("align novtable dllimport dllexport naked defined".split())  # else plain names
_WINDOWS = re.compile(r"\b(?:WINAPI|CALLBACK|APIENTRY)\b")
_CUT = "…"  # opens the line of a lean header that says how much of it is missing
_CALLED = {"C": "", "E": "", "A": "__cdecl", "G": "__stdcall", "I": "__fastcall"}
_MADE = ("??_G", "??_E")  # destructors that the compiler makes, once the written one is there


@dataclass(frozen=True)
class Prototype:
    """`name` has its scopes. `is_member` says that there is a `this`, `gives_enum` that the symbol's
    result is an enumeration, which no number turns into by itself, and `gives_object` that it is a
    class: the caller then has a place for it, whose address comes ahead of the parameters. `calling` is
    how it is called, where that has to be written: `result` is a type and nothing else, whose end stands
    in `after` if it goes around the name, as `)(int)` of `void (*`. `code` is that of `Shape`, empty for a
    function without one, and `enums` are the types of the symbol that are enumerations."""

    result: str
    name: str
    parameters: tuple[Parameter, ...]
    behind: str = ""
    is_member: bool = False
    gives_enum: bool = False
    gives_object: bool = False
    origin: str = "the headers"
    calling: str = ""
    after: str = ""
    code: str = ""
    enums: frozenset[Type] = frozenset()

    @property
    def head(self) -> str:
        listed = ", ".join(one.text for one in self.parameters)
        ahead = "" if is_conversion(self.name) else f"{self.result} "  # else it is told twice
        own = " ".join(filter(None, (self.calling, f"{self.name}({listed})", self.behind)))
        return f"{ahead.rstrip() if ahead.endswith('* ') and self.after else ahead.lstrip()}{own}{self.after}"

    @property
    def given(self) -> str:
        """The type of what it gives, as it stands in a cast."""
        return f"{self.result}{self.after}"


def is_operator(method: str) -> bool:
    """Whether the last part of a name is that of an operator, such as `operator new[]`."""
    return method.startswith("operator") and not method.isidentifier()


def name_pattern(method: str) -> str:
    """The name of a function up to its `(`. That of a conversion has any type."""
    if is_conversion(method):
        return r"\boperator\s*(?!(?:new|delete)\b)[A-Za-z_][^(;]*\("
    if not is_operator(method):
        return rf"\b{re.escape(method)}\s*\("
    signs = r"\s*".join(map(re.escape, re.findall(r"\w+|[^\w\s]", method)))
    return rf"\b{signs}\s*\("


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
            found.append((Body(head, words(f"{_plainly_called(one.text)};")), one.text))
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
            shown = squeeze(readable(codes[0][start:end].translate({1: " ", 2: " "}))).partition("{")[0]
            plain = _plainly_called(body.text.partition("{")[0].rstrip("; "))
            found.setdefault(body._replace(text=f"{plain};"), shown)
    return list(found.items())


def _plainly_called(text: str) -> str:
    """The text with the compiler's own word for what the macros of the Windows headers stand for."""
    return _WINDOWS.sub("__stdcall", text)


def _path_of(one: Type) -> tuple[str, ...]:
    """The scopes and the name of the class or the enumeration that a type leads to, or nothing."""
    while isinstance(one, tuple) and one[0] in ("A", "P", "Q", "R"):
        one = one[-1]
    is_plain = isinstance(one, tuple) and one[0] == "C" and all(name and given is None for name, given in one[1])
    return tuple(name for name, _ in one[1]) if is_plain else ()


def _of_declaration(text: str, display: str, inner: frozenset[str], meant: Signature | None) -> Prototype | None:
    """The declaration as the head of a definition outside of the class."""
    scope, method = split_name(display)
    is_static = method in _ALLOCATING or bool(re.search(r"\bstatic\b", text.partition("(")[0]))
    head = read_head(text, scope.rpartition("::")[2])
    if head is None or not _is_same_name(head.name, method):
        return None
    places = {name: f"{scope}::{name}" for name in inner}  # what only the class knows by its bare name
    if path := _path_of(meant.result if meant else None):  # the symbol knows those of its bases as well
        places[path[-1]] = "::".join(path)

    def placed(kind: str) -> str:
        names = "|".join(map(re.escape, sorted(places)))
        return re.sub(rf"(?<![\w:])(?<!:: )({names})\b", lambda match: places[match[1]], kind) if names else kind

    parameters = parameter_list(head.parameters)
    kinds = meant.parameters if meant and meant.parameters is not None else ()
    if len(kinds) == len(parameters):
        parameters = [replace(one, kind=kind) for one, kind in zip(parameters, kinds)]
    result, name = placed(head.before), split_name(head.name)[1]
    if is_conversion(name):
        result = placed(squeeze(name.partition("operator")[2]))
        name = f"operator {result}"
    return Prototype(
        result, f"{scope}::{name}" if scope else name, tuple(parameters), head.behind,
        bool(scope) and not is_static, calling=head.calling, after=placed(head.after),
    )  # fmt: skip


def _is_same_name(written: str, method: str) -> bool:
    """Of a conversion only the symbol tells to what: `bool32_t` is another word for it."""
    written = split_name(squeeze(written))[1]
    if is_conversion(method):
        return is_conversion(written)
    return re.sub(r"\s+", "", written) == re.sub(r"\s+", "", method)


def _whole(lines: Sequence[str]) -> str:
    """The header without what its lines only tell; a class that was cut is closed."""
    text = without_comments("\n".join(line for line in lines if not line.lstrip().startswith(_CUT)))
    macros = specifier_macros(text)
    text = expanded_specifiers(_DIRECTIVE.sub("", text), macros)  # with the lines that a `\\` adds to it
    return text + "\n};" * max(text.count("{") - text.count("}"), 0)


def _declared(symbol: str, display: str, lines: Sequence[str]) -> Prototype | None:
    text = _whole(lines)
    scope, method = split_name(display)
    if not is_operator(method) and method.strip("~") not in text:
        return None
    found, inner = _in_class(text, scope, method) if scope else (_at_file_level(text, method), frozenset())
    if not found:
        return None
    is_msvc = symbol.startswith("?")
    target = Target(symbol.lstrip("."), ((True, _plainly_called(text).encode("utf-8")),))
    body = target.among(body for body, _ in found)
    if body is None:
        return None
    prototype = _of_declaration(dict(found)[body], display, inner, symbol_signature(symbol.lstrip(".")))
    if prototype and is_msvc and (shape := shape_of(symbol)):
        if scope and prototype.is_member != shape.is_member:  # no other overload may differ in that alone
            return None
        prototype = replace(prototype, **shape.facts)
    return prototype


# --- the symbol -------------------------------------------------------------------------------


class Shape(NamedTuple):
    """`code` is how the function is called: `A` __cdecl, `E` __thiscall, `G` __stdcall, `I` __fastcall."""

    is_member: bool  # it has a `this`
    code: str
    gives_enum: bool
    gives_object: bool
    enums: frozenset[Type] = frozenset()

    @property
    def facts(self) -> dict[str, object]:
        """What a prototype has of it, however that was found."""
        return {name: getattr(self, name) for name in ("code", "gives_enum", "gives_object", "enums")}


class _Kinds(_Typed):
    """Notes which of the types are enumerations: as types they are the same as classes."""

    def __init__(self, text: str) -> None:
        super().__init__(text)
        self.enums: set[Type] = set()

    def _type(self) -> Type:
        start = self.at
        found = super()._type()
        if self.text.startswith("W4", start):
            self.enums.add(found)
        return found


def shape_of(symbol: str) -> Shape | None:
    """What an MSVC name says of its function beside the types. None if that can't be read."""
    reader = _Kinds(symbol)
    try:
        names = reader.name().path
        kind = reader._next()
        if not "A" <= kind <= "Y" or kind < "Y" and (ord(kind) - ord("A")) % 8 > 5:
            return None
        is_member = kind < "Y" and (ord(kind) - ord("A")) % 8 not in (2, 3)
        if is_member:
            reader._skip_wide()
            reader._qualifiers()
        if not is_member and symbol.startswith("EA", reader.at):
            reader.at += 1  # __ptr64 before the Win64 calling convention
        code, start = symbol[reader.at : reader.at + 1], reader.at
    except (_Unreadable, RecursionError):
        return None
    if code not in _CALLED or not names:
        return None
    try:
        reader._function()
    except (_Unreadable, RecursionError):  # then some types are not known, but how it is called is
        pass
    result = symbol[start + 1 :]
    gives_object = re.match(r"\?[AB][TUV]", result) is not None
    return Shape(is_member, code, result.startswith(("W", "?AW")), gives_object, frozenset(reader.enums))


def _of_symbol(symbol: str, display: str) -> Prototype | None:
    meant, shape = symbol_signature(symbol), shape_of(symbol)
    if meant is None or shape is None or meant.parameters is None:
        return None
    scopes, own = split_name(display)
    is_special = bool(scopes) and own.strip("~") == scopes.rpartition("::")[2]
    is_word = own.isidentifier() and own not in KEYWORDS - _ONLY_IN_DECLSPEC
    if not is_special and (meant.result is None or not is_word and not is_operator(own)):
        return None
    try:
        called = convention_in(symbol)
        parameters = [read_parameter(spelled(kind, "", called), kind) for kind in meant.parameters]
        around = spelled(meant.result, _PLACE_OF_NAME, called) if not is_special else ""
    except (TypeError, ValueError):
        return None
    result, _, after = around.partition(_PLACE_OF_NAME)
    return Prototype(
        result.rstrip(), display, tuple(parameters), " ".join(sorted(meant.cv)),
        shape.is_member, origin="the symbol", calling=calling_of(shape, "..." in meant.parameters),
        after=after, **shape.facts,
    )  # fmt: skip


def calling_of(shape: Shape, is_open: bool = False) -> str:
    """How a function is called, where that has to be written. `is_open` is one with a `...`."""
    is_default = is_open or shape.code == "A" and not shape.is_member
    return "" if is_default else _CALLED[shape.code]


def prototype_of(symbol: str, display: str, lines: Sequence[str] = ()) -> Prototype | None:
    """The head that a definition of the function has, `display` being its readable name. None if
    neither the headers nor the symbol tell it for sure."""
    if is_mangled_operator(symbol):
        display = written_name(display)
    name = neutral_name(symbol)
    if name is None or "::".join(filter(None, split_name(display))) != display:
        return None
    if name.endswith(CONVERSION) and not is_conversion(display):  # to what, only a header has a word for
        scope = name.rpartition("::")[0]
        return _declared(symbol, f"{scope}::operator auto", lines) if scope and lines else None
    if symbol.startswith(_MADE):
        return Prototype("", display, (), "", True, origin="the symbol")
    if lines and (found := _declared(symbol, display, lines)):
        return found
    if symbol.startswith("?"):
        return _of_symbol(symbol, display)
    return inferred_prototype(symbol, display) if not lines or not any(line.strip() for line in lines) else None
