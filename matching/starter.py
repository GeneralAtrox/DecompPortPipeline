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

from core.broker_zword import is_placeholder_pseudocode
from matching.starter_body import WRITTEN, masked, restored, with_prototype
from matching.starter_signature import prototype_of, shape_of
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
_PLACE_OF_THIS = r"\(\s*((?:%s)*)([A-Za-z_][\w: ]*?[\s*&]+)(%s)\s*(?:,\s*|(?=\)))"
_THIS_IN_REGISTER = re.compile(_PLACE_OF_THIS % ("(?!)", "param_1|ecx"))
# On the stack it is the first word, whatever registers a draft lists ahead of it.
_THIS_ON_STACK = re.compile(_PLACE_OF_THIS % (r"[^(),]*\b(?:ecx|edx)\s*,\s*", r"[A-Za-z_]\w*"))
_NO_FIRST_WORD = re.compile(r"ecx|edx|this|stack_(?!4$)\w+|param_(?!1$)\d+|arg(?!_?0$)\w+")
_UNSURE = re.compile(r"__opaque|unknown_\w+|/\* WARNING|halt_baddata|unaff_|in_[A-Z]{2,3}\b")
_CW_BASIC = {
    "v": "void", "b": "bool", "c": "char", "s": "short", "i": "int", "l": "long",
    "x": "long long", "f": "float", "d": "double", "w": "wchar_t", "e": "...",
}  # fmt: skip
_MACHINE_NAME = r"param_\d+|arg_?\d+|stack_[0-9a-f]+"
_QUALIFIERS = frozenset("const volatile unsigned signed struct class enum".split())
_PLAIN_NAMES = {
    "bool": "flag", "float": "amount", "double": "amount", "void": "data", "wchar_t": "letter",
    "char": "letter", "short": "value", "int": "value", "long": "value", "uint8_t": "byte",
    "uint16_t": "value", "uint32_t": "value", "uint64_t": "value", "undefined": "byte",
    "undefined1": "byte", "undefined2": "value", "undefined4": "value", "undefined8": "value",
    "uint": "value", "ushort": "value", "byte": "byte", "code": "callback",
}  # fmt: skip
_TYPE_WORDS = _QUALIFIERS | _PLAIN_NAMES.keys() | frozenset(
    "union new delete default case switch this operator template register".split()
)
MAX_LISTED = 12


@dataclass(frozen=True)
class StarterResult:
    """`notes` say what the draft rests on. They are for the dossier: `source_code` is the file
    that a worker goes on with, and holds code only."""

    source_code: str
    provenance_sources: tuple[str, ...]
    confidence: float
    elapsed_ms: float
    notes: tuple[str, ...] = ()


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


def _give_this(code: str, is_on_stack: bool = False) -> str:
    """Make a member function of it: the first parameter becomes `this`. That is one in a register,
    unless the function has it `is_on_stack`."""
    head, body = _split_signature(code)
    declared = (_THIS_ON_STACK if is_on_stack else _THIS_IN_REGISTER).search(head)
    if not declared or re.search(r"\bthis\b", head) or _NO_FIRST_WORD.fullmatch(declared[3]) and is_on_stack:
        return code
    if not is_on_stack and "__stdcall" in head:  # Ghidra found nothing in `ecx`: all that it lists is real
        return code
    kind, name = declared[2].strip(), declared[3]
    head = re.sub(r",\s*\)", ")", f"{head[: declared.start()]}({declared[1]}{head[declared.end() :]}")
    head = re.sub(r"__(?:thiscall|fastcall)\s+", "", head)
    if re.search(WRITTEN.format(name=name), body):  # `this` itself cannot be written
        body = re.sub(rf"\b{name}\b", "cursor", body)
        return head + body.replace("{", f"{{\n  {kind} cursor = ({kind})this;", 1)

    def used(match: re.Match) -> str:
        cast = f"({kind})this"
        return f"({cast})" if body[match.end() :].lstrip().startswith(("[", "->", ".", "(")) else cast

    return head + re.sub(rf"\b{name}\b", used, body)


def _split_types(text: str) -> list[str]:
    """What stands between the commas of a parameter list, those of a template's not counted."""
    parts, depth = [""], 0
    for letter in text:
        depth += (letter in "(<[") - (letter in ")>]")
        if letter == "," and not depth:
            parts.append("")
        else:
            parts[-1] += letter
    return [part.strip() for part in parts if part.strip() not in ("", "void")]


def declared_names(types: Sequence[str], method: str, count: int | None = None) -> tuple[str, ...]:
    """The parameter names of `T::f` in the lines of a header; empty where it does not say. Of
    several functions of that name only those of `count` parameters matter, and where they differ
    in a name none is given."""
    scope, _, name = method.rpartition("::")
    types = [re.sub(r"(\)\s*(?:const\s*)?)\{.*", r"\1", line) for line in types]  # no calls in bodies
    owner, found = scope.rpartition("::")[2], []
    inside = not scope
    for line in types:
        if opened := re.match(r"\s*(?:class|struct)\s+(\w+)\s*(?::[^:]|\{|$)", line):
            inside = opened[1] == owner
        listed = re.search(rf"(?<![\w~]){re.escape(name)}\s*\(([^;{{]*)\)", line)
        if inside and listed:
            parts = _split_types(listed[1])
            names = [re.match(r"[^=]*?[\w>*&\s][\s*&]+([A-Za-z_]\w*)\s*(?:\[.*\]\s*)?(?:=.*)?$", part)
                     for part in parts]  # fmt: skip
            found.append(tuple(
                "" if match is None or match[1] in _TYPE_WORDS else match[1] for match in names
            ))  # fmt: skip
    if len(found) > 1:
        found = [names for names in found if count is None or len(names) == count]
    if not found or len({len(names) for names in found}) > 1:
        return ()
    return tuple(names[0] if len(set(names)) == 1 else "" for names in zip(*found))


def name_for(kind: str) -> str:
    """A plain name for a parameter of which only the type is known: `point` for `LHPoint*`."""
    if "(*" in kind:
        return "callback"
    is_address = kind.rstrip().endswith(("*", "&", "]"))
    words = [w for w in re.findall(r"\w+", kind.rpartition("::")[2]) if w not in _QUALIFIERS]
    base = words[-1] if words else "int"
    if base not in _PLAIN_NAMES:
        if re.fullmatch(r"[usf]\d+", base):  # the short names of the GameCube SDK
            return "amount" if base[0] == "f" else "value"
        base = re.sub(r"^[A-Z]+(?=[A-Z][a-z])", "", base)
        return base.lower() if base.isupper() else base[:1].lower() + base[1:]
    if base in ("char", "wchar_t") and is_address:
        return "text"
    return "data" if is_address and base == "void" else _PLAIN_NAMES[base] + "s" * is_address


def _name_parameters(
    code: str, member: bool, known: Sequence[str], kinds: Sequence[str], local_names: Mapping[str, str]
) -> str:
    """Give each parameter its name: the one from outside, that of the header, else one that says
    its type. `kinds` are the types from a reference symbol; without them the draft's are taken."""
    for old, new in local_names.items():
        code = re.sub(rf"\b{re.escape(old)}\b", new, code)
    head, _ = _split_signature(code)
    listed = _split_types(head.partition("(")[2].rpartition(")")[0])
    places = {}
    for index, part in enumerate(listed):
        if found := re.search(rf"({_MACHINE_NAME})(?:\s*\[.*\])?$", part):
            places[found[1]] = index, part[: found.start()].strip()
    for number in dict.fromkeys(_PARAMETER.findall(code)):  # used, but not in the signature
        places.setdefault(f"param_{number}", (int(number) - 1 - member, "int"))
    taken = set(re.findall(r"[A-Za-z_]\w*", code)) | _TYPE_WORDS
    for old, (index, kind) in sorted(places.items(), key=lambda item: item[1][0]):
        name = known[index] if 0 <= index < len(known) else ""
        if not name:
            name = stem = name_for(kinds[index] if 0 <= index < len(kinds) else kind)
            number = 2
            while name in taken:
                name, number = f"{stem}{number}", number + 1
        taken.add(name)
        code = re.sub(rf"\b{old}\b", name, code)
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
    types: Sequence[str] = (),
    header: Sequence[str] = (),
) -> StarterResult:
    """Fuse the sources. `symbols` maps the target build's addresses to mangled names, and `types`
    are lines of the project's headers, which declare the function and name its parameters. They may
    be cut to a dossier's size: `header` is then the text that the prototype is looked for in."""
    start = time.perf_counter()
    symbols = dict(symbols or {})
    if zword_code and is_placeholder_pseudocode(zword_code):
        zword_code = None  # the disassembly says more
    display = pretty_name(symbol_name)
    class_name, _, _ = display.rpartition("::")
    used: list[str] = []
    parameters = codewarrior_parameters(reference_name or symbol_name)
    prototype = prototype_of(symbol_name, display, header or types)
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
        code, aside = masked(code)  # a word in a comment or a literal is no parameter and no type
        shape = shape_of(symbol_name) if symbol_name.startswith("?") else None
        if shape:  # the mangled name says; a decompiler only guesses
            member = bool(class_name) and shape.is_member
        elif symbol_name.startswith("?"):
            member = bool(class_name) and bool(_MSVC_THISCALL.search(symbol_name))
        else:
            member = bool(class_name) and ("__thiscall" in code or bool(prototype and prototype.is_member))
        if member:
            code = _give_this(code, bool(shape and shape.has_this_on_stack))
        if prototype is None:
            known = declared_names(types, display, None if parameters is None else len(parameters))
            code = _name_parameters(code, member, known, parameters or (), local_names or {})
        code = restored(_GHIDRA_TYPE.sub(lambda m: _GHIDRA_TYPES[m[1]], code), aside)
        code = name_places(code, symbols)
        confidence -= 0.15 if unsure else 0.0
    if prototype is not None:  # last, as nothing above may touch the words of a header
        code = with_prototype(code, prototype, local_names or {}, parameters or (), name_for)
    if symbols:
        used.append("symbols")

    notes = [f"Unverified draft from {base}: {display} ({build_id or 'target'} @ 0x{va:08X})."]
    if prototype is not None:
        notes.append(f"Its prototype is that of {prototype.origin}.")
    if reference_code or reference_name:
        label = f"reference:{ref_build_id or 'build'}"
        used.append(label)
        confidence += 0.15
        if reference_name:
            notes.append(f"{ref_build_id or 'Reference'} symbol: {reference_name}")
            if parameters is not None:
                listed = ", ".join(parameters) or "none"
                notes.append(f"Parameter types from that symbol: {listed}")
        if reference_code:
            own = pretty_name(reference_name) if reference_name else ""
            calls = calls_named(reference_code, reference_symbols or {}, own)
            if calls:
                notes.append(f"Reference calls: {', '.join(calls)}")
    if strings:
        quoted = ", ".join(repr(text[:60]) for text in strings[:MAX_LISTED])
        notes.append(f"Strings referred to: {quoted}")
    return StarterResult(
        source_code=code + "\n",
        provenance_sources=tuple(dict.fromkeys(used)),
        confidence=round(min(max(confidence, 0.05), 0.9), 2),
        elapsed_ms=(time.perf_counter() - start) * 1000,
        notes=tuple(notes),
    )
