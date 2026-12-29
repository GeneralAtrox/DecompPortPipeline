"""Names and types of a starter as C++ writes them: what a mangled name reads as, the functions that a
draft calls, and a plain name for a parameter of which only the type is known."""
from __future__ import annotations

import re
from collections.abc import Mapping

from core.cxx.symbol_types import Type, symbol_signature
from matching.code_aside import masked, restored
from matching.starter.itanium_cw import itanium
from symbols.neutral_names import CONVERSION, neutral_name, written_name

_PLACE = re.compile(
    r"(?<![A-Za-z0-9])(?:FUN_|SUB_|sub_|LAB_|_?DAT_|func_0x)0*([0-9a-fA-F]{5,16})\b"
)
# CodeWarrior names as Ghidra shows them. Those that begin with `__` are of operators and the like.
_PPC_CALL = re.compile(r"(?<![\w.>])(?:_([A-Za-z]\w*__\w+)|_?(__[a-z]\w*?__[FQ\d]\w*))(?=\()")
_CALL = re.compile(
    r"(?<![\w.>~:])((?:[A-Za-z_]\w*::)*(?:operator\b\s*(?:\(\)|(?:new|delete)\b(?:\[\])?|[^\w\s(][^\w(]*|[\w:*& ]+?)"
    r"|~?[A-Za-z_]\w*))\("
)
_NO_CALLS = frozenset("if while for switch return sizeof __opaque void".split())
_CONVENTION = {"A": "", "G": "__stdcall ", "I": "__fastcall "}
_CW_BASIC = {
    "v": "void", "b": "bool", "c": "char", "s": "short", "i": "int", "l": "long",
    "x": "long long", "f": "float", "d": "double", "w": "wchar_t", "e": "...",
}  # fmt: skip
_QUALIFIERS = frozenset("const volatile unsigned signed struct class enum".split())
_PLAIN_NAMES = {
    "bool": "flag", "float": "amount", "double": "amount", "void": "data", "wchar_t": "letter",
    "char": "letter", "short": "value", "int": "value", "long": "value", "uint8_t": "byte",
    "int8_t": "byte", "int16_t": "value", "int32_t": "value", "int64_t": "value",
    "size_t": "size", "ssize_t": "size", "intptr_t": "address", "uintptr_t": "address", "ptrdiff_t": "offset",
    "uint16_t": "value", "uint32_t": "value", "uint64_t": "value", "undefined": "byte",
    "undefined1": "byte", "undefined2": "value", "undefined4": "value", "undefined8": "value",
    "uint": "value", "ushort": "value", "byte": "byte", "code": "callback",
}  # fmt: skip
MAX_LISTED = 12


def pretty_name(symbol: str) -> str:
    """`Class::method` for a mangled name, `Class::operator new` for that of an operator. A name that
    cannot be read, or a conversion to a type for which there are no words, is made an identifier."""
    if decoded := itanium(symbol):
        return decoded.name
    name = neutral_name(symbol)
    scope, _, method = (name or "").rpartition("::")
    if method in ("{ctor}", "{dtor}") and scope:
        last = scope.rpartition("::")[2]
        return f"{scope}::{last}" if method == "{ctor}" else f"{scope}::~{last}"
    if method == CONVERSION and scope and (target := _conversion_target(symbol)):
        return f"{scope}::operator {target}"
    if name is None or method[:1] == "{":
        return re.sub(r"[^\w:~]", "_", symbol.lstrip("."))
    return written_name(name) if is_mangled_operator(symbol) else name


def is_mangled_operator(symbol: str) -> bool:
    """Whether it may be one: a function in C can be called `new`."""
    return symbol.startswith("??") or symbol.removeprefix(".").startswith("__")


def _conversion_target(symbol: str) -> str:
    """The type behind `operator`; empty if it has no words, or needs more than words."""
    try:
        meant = symbol_signature(symbol.lstrip("."))
        text = spelled(meant.result) if meant and meant.result else ""
    except (TypeError, ValueError):
        return ""
    return "" if re.search(r"[(\[]", text) else text


def spelled(one: Type, inner: str = "", called: str = "") -> str:
    """A type of a symbol as C++ writes it around `inner`. ValueError if some of it is not known. `called`
    is how the functions in it are called, see `convention_in`."""
    if isinstance(one, str):
        word = {"long long": "__int64", "unsigned long long": "unsigned __int64"}.get(one, one)
        return f"{word} {inner}" if inner[:1].isidentifier() else word + inner
    match one:
        case ("P" | "R" as code, held):
            sign = "*" if code == "P" else "&"
            text = f"{sign} {inner}" if inner[:1].isalpha() or inner[:1] == "_" else sign + inner
            core = held[2] if held and held[0] == "Q" else held
            how = called if core and core[0] == "F" else ""
            return spelled(held, f"({how}{sign}{inner})" if core and core[0] in ("A", "F") else text, called)
        case ("Q", said, held):
            core = held[0] if not isinstance(held, str) else ""
            if core == "P":
                return spelled(held, f" {said} {inner}".rstrip(), called)
            return f"{said} {spelled(held, inner, called)}"
        case ("A", length, held):
            return spelled(held, f"{inner}[{'' if length is None else length}]", called)
        case ("F", result, taken):
            return spelled(result, f"{inner}({', '.join(spelled(kind, '', called) for kind in taken)})", called)
        case ("C", names) if all(name and arguments is None for name, arguments in names):
            return spelled("::".join(name for name, _ in names), inner)
    raise ValueError(f"no words for {one!r}")


def convention_in(symbol: str) -> str:
    """How the functions are called that the types of an MSVC name lead to: the types themselves do not
    say it. ValueError if that is not one way for all of them."""
    found = set(re.findall(r"[P-S]6([A-Z])", symbol)) if symbol.startswith("?") else set()
    if len(found) > 1 or not found <= _CONVENTION.keys():
        raise ValueError(f"functions that are called in several ways: {symbol}")
    return _CONVENTION[found.pop()] if found else ""


def codewarrior_parameters(symbol: str) -> tuple[str, ...] | None:
    """Parameter types from a CodeWarrior name, or None when it is not one that can be read."""
    name = symbol.lstrip(".")
    start = re.search(r"__(?=[FQ\d])", name[1:])
    if not start:
        return None
    rest = name[start.end() + 1 :]
    try:
        if rest[0] != "F":
            _, rest = _cw_name(rest)
        rest = rest.removeprefix("C")
        if not rest.startswith("F"):
            return None
        rest, found = rest[1:], []
        while rest:
            kind, rest = _cw_type(rest)
            found.append(kind)
    except (ValueError, IndexError):
        return None
    return () if found == ["void"] else tuple(found)


def _cw_name(text: str) -> tuple[str, str]:
    """A plain or qualified class name and what follows it."""
    count = 1
    if text.startswith("Q"):
        count, text = int(text[1]), text[2:]
    parts = []
    for _ in range(count):
        length = re.match(r"\d+", text)
        if not length:
            raise ValueError("no name length")
        end = length.end() + int(length[0])
        parts.append(text[length.end() : end])
        text = text[end:]
    return "::".join(parts), text


def _cw_type(text: str) -> tuple[str, str]:
    code, rest = text[0], text[1:]
    if code in "PR":
        inner, rest = _cw_type(rest)
        return inner + ("*" if code == "P" else "&"), rest
    if code in "CVUS":
        word = {"C": "const", "V": "volatile", "U": "unsigned", "S": "signed"}[code]
        inner, rest = _cw_type(rest)
        return f"{word} {inner}", rest
    if code.isdigit() or code == "Q":
        return _cw_name(text)
    if code == "F":  # a function type: parameters, `_`, result
        parameters = []
        while not rest.startswith("_"):
            kind, rest = _cw_type(rest)
            parameters.append(kind)
        result, rest = _cw_type(rest[1:])
        return f"{result} (*)({', '.join(parameters)})", rest
    return _CW_BASIC[code] if code in _CW_BASIC else _unsupported(code), rest


def _unsupported(code: str) -> str:
    raise ValueError(f"type code {code!r}")


def name_places(code: str, symbols: Mapping[int, str]) -> str:
    """The code with recovered names in place of addresses, but for what stands in comments and literals."""

    def named(match: re.Match) -> str:
        symbol = symbols.get(int(match[1], 16))
        return pretty_name(symbol) if symbol else match[0]

    def called(match: re.Match) -> str:
        if match[2] and neutral_name(match[2]) is None:
            return match[0]
        return pretty_name("." + (match[1] or match[2]))

    code, aside = masked(code)
    return restored(_PPC_CALL.sub(called, _PLACE.sub(named, code)), aside)


def calls_named(code: str, symbols: Mapping[int, str], own: str = "") -> tuple[str, ...]:
    """The functions a piece of pseudocode calls, by recovered name where there is one."""
    found = dict.fromkeys(_CALL.findall(name_places(masked(code)[0], symbols)))
    return tuple(name for name in found if name not in _NO_CALLS and name != own)[:MAX_LISTED]


def name_for(kind: str) -> str:
    """A plain name for a parameter of which only the type is known: `point` for `LHPoint*`."""
    if re.search(r"\((?:\s*\w+\s+)*\*", kind):
        return "callback"
    is_address = kind.rstrip().endswith(("*", "&", "]"))
    words = [w for w in re.findall(r"\w+", kind.rpartition("::")[2]) if w not in _QUALIFIERS]
    base = (words[-1].lstrip("0123456789") if words else "") or "int"  # `4node` in a template's name
    if base not in _PLAIN_NAMES:
        if re.fullmatch(r"[usf]\d+", base):  # the short names of the GameCube SDK
            return "amount" if base[0] == "f" else "value"
        base = re.sub(r"^[A-Z]+(?=[A-Z][a-z])", "", base)
        return base.lower() if base.isupper() else base[:1].lower() + base[1:]
    if base in ("char", "wchar_t") and is_address:
        return "text"
    return "data" if is_address and base == "void" else _PLAIN_NAMES[base] + "s" * is_address
