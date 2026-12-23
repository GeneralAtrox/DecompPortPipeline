"""A first C++ draft of one function, fused from whatever the analysis tools could say.

The body comes from Ghidra, else Zword, else the disassembly. Addresses become recovered names,
a member function gets its `this`, and a reference build adds what its symbols say about types.
The draft is a starting point: nothing here claims that it compiles or matches.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Mapping, Sequence

from symbols.neutral_names import neutral_name

_PLACE = re.compile(
    r"(?<![A-Za-z0-9])(?:FUN_|SUB_|sub_|LAB_|_?DAT_|func_0x)0*([0-9a-fA-F]{5,8})\b"
)
_PPC_CALL = re.compile(r"(?<![\w.>])_([A-Za-z]\w*__\w+)(?=\()")
_PARAMETER = re.compile(r"\bparam_(\d+)\b")
_GHIDRA_TYPES = {
    "undefined8": "uint64_t", "undefined4": "uint32_t", "undefined2": "uint16_t",
    "undefined1": "uint8_t", "undefined": "uint8_t", "byte": "uint8_t",
    "uint": "unsigned int", "ushort": "unsigned short",
}  # fmt: skip
_GHIDRA_TYPE = re.compile(r"\b(" + "|".join(_GHIDRA_TYPES) + r")\b")
_MSVC_THISCALL = re.compile(r"@@[A-V][A-D]?E")
_UNSURE = re.compile(r"__opaque|unknown_\w+|/\* WARNING|halt_baddata|unaff_|in_[A-Z]{2,3}\b")
_CW_BASIC = {
    "v": "void", "b": "bool", "c": "char", "s": "short", "i": "int", "l": "long",
    "x": "long long", "f": "float", "d": "double", "w": "wchar_t", "e": "...",
}  # fmt: skip
MAX_LISTED = 12


@dataclass(frozen=True)
class StarterResult:
    source_code: str
    provenance_sources: tuple[str, ...]
    confidence: float
    elapsed_ms: float


def pretty_name(symbol: str) -> str:
    """`Class::method` for a mangled name; a name that cannot be read is made an identifier."""
    name = neutral_name(symbol)
    if name is None:
        return re.sub(r"[^\w:~]", "_", symbol.lstrip("."))
    scope, _, method = name.rpartition("::")
    if method in ("{ctor}", "{dtor}") and scope:
        last = scope.rpartition("::")[2]
        method = last if method == "{ctor}" else f"~{last}"
    return f"{scope}::{method}" if scope else method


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
    def named(match: re.Match) -> str:
        symbol = symbols.get(int(match[1], 16))
        return pretty_name(symbol) if symbol else match[0]

    code = _PLACE.sub(named, code)
    return _PPC_CALL.sub(lambda match: pretty_name("." + match[1]), code)


def calls_named(code: str, symbols: Mapping[int, str], own: str = "") -> tuple[str, ...]:
    """The functions a piece of pseudocode calls, by recovered name where there is one."""
    named = name_places(code, symbols)
    found = dict.fromkeys(re.findall(r"(?<![\w.>])([A-Za-z_~][\w~]*(?:::~?[\w~]+)*)\(", named))
    skip = {"if", "while", "for", "switch", "return", "sizeof", "__opaque", "void", own}
    return tuple(name for name in found if name not in skip)[:MAX_LISTED]


def _split_signature(code: str) -> tuple[str, str]:
    head, brace, body = code.partition("{")
    return (head, brace + body) if brace else ("", code)


def _give_this(code: str, class_name: str) -> str:
    """Make a member function of it: the first parameter becomes `this`, and the body keeps the
    parameter's type under the name `self`."""
    head, body = _split_signature(code)
    declared = re.search(r"\(\s*([A-Za-z_][\w ]*?[\s*]+)(param_1|ecx)\s*(?:,\s*|(?=\)))", head)
    if not declared:
        return code
    kind, name = declared[1].strip(), declared[2]
    head = head[: declared.start()] + "(" + head[declared.end() :]
    head = re.sub(r"__(?:thiscall|fastcall)\s+", "", head)
    body, uses = re.subn(rf"\b{name}\b", "self", body)
    if uses:
        body = body.replace("{", f"{{\n  {kind} self = ({kind})this;  // {class_name}*", 1)
    return head + body


def _rename_parameters(code: str, member: bool, local_names: Mapping[str, str]) -> str:
    code = _PARAMETER.sub(
        lambda m: local_names.get(m[0], f"arg{int(m[1]) - 1 if member else int(m[1])}"), code
    )
    for old, new in local_names.items():
        code = re.sub(rf"\b{re.escape(old)}\b", new, code)
    return code


def synthesize_starter(
    symbol_name: str,
    va: int,
    *,
    ghidra_code: str | None = None,
    zword_code: str | None = None,
    reference_code: str | None = None,
    reference_name: str | None = None,
    disassembly: Sequence[str] = (),
    symbols: Mapping[int, str] | None = None,
    reference_symbols: Mapping[int, str] | None = None,
    local_names: Mapping[str, str] | None = None,
    strings: Sequence[str] = (),
    build_id: str = "",
    ref_build_id: str = "",
) -> StarterResult:
    """Fuse the sources. `symbols` maps the target build's addresses to mangled names."""
    start = time.perf_counter()
    symbols = dict(symbols or {})
    display = pretty_name(symbol_name)
    class_name, _, _ = display.rpartition("::")
    used: list[str] = []
    if ghidra_code:
        base, code, confidence = "ghidra", ghidra_code.strip(), 0.55
    elif zword_code:
        base, code, confidence = "zword", zword_code.strip(), 0.4
    else:
        base, confidence = "disassembly", 0.1
        listing = "\n".join(f"  // {line}" for line in disassembly) or "  // nothing disassembled"
        code = f"void {display}()\n{{\n{listing}\n}}"
    used.append("zword:0.2.3" if base == "zword" else base)
    if ghidra_code and zword_code:
        used.append("zword:0.2.3")
        confidence += 0.05
    if base != "disassembly":
        unsure = bool(_UNSURE.search(code))
        own = re.compile(rf"\b(?:FUN_|sub_)0*{va:x}\b", re.IGNORECASE)
        code = own.sub(lambda _: display, code)
        if symbol_name.startswith("?"):  # the mangled name says; a decompiler only guesses
            member = bool(class_name) and bool(_MSVC_THISCALL.search(symbol_name))
        else:
            member = bool(class_name) and "__thiscall" in code
        if member:
            code = _give_this(code, class_name)
        code = _rename_parameters(code, member, local_names or {})
        code = _GHIDRA_TYPE.sub(lambda m: _GHIDRA_TYPES[m[1]], code)
        code = name_places(code, symbols)
        confidence -= 0.15 if unsure else 0.0
    if symbols:
        used.append("symbols")

    notes = [f"// {display} ({build_id or 'target'} @ 0x{va:08X}). Unverified draft from {base}."]
    if reference_code or reference_name:
        label = f"reference:{ref_build_id or 'build'}"
        used.append(label)
        confidence += 0.15
        if reference_name:
            notes.append(f"// {ref_build_id or 'Reference'} symbol: {reference_name}")
            parameters = codewarrior_parameters(reference_name)
            if parameters is not None:
                listed = ", ".join(parameters) or "none"
                notes.append(f"// Parameter types from that symbol: {listed}")
        if reference_code:
            own = pretty_name(reference_name) if reference_name else ""
            calls = calls_named(reference_code, reference_symbols or {}, own)
            if calls:
                notes.append(f"// Reference calls: {', '.join(calls)}")
    if strings:
        quoted = ", ".join(repr(text[:60]) for text in strings[:MAX_LISTED])
        notes.append(f"// Strings referred to: {quoted}")
    return StarterResult(
        source_code="\n".join([*notes, "", code]) + "\n",
        provenance_sources=tuple(dict.fromkeys(used)),
        confidence=round(min(max(confidence, 0.05), 0.9), 2),
        elapsed_ms=(time.perf_counter() - start) * 1000,
    )
