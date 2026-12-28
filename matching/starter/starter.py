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

from core.broker_zword import VERSION as ZWORD_VERSION, is_placeholder_pseudocode
from matching.code_aside import masked, restored
from matching.starter.body import with_prototype
from matching.starter.indexed import IndexedNames
from matching.starter.draft import declared_names, drafted_prototype, give_this, name_parameters, parameter_places
from matching.starter.names import (
    MAX_LISTED, calls_named, codewarrior_parameters, name_for, name_places, pretty_name,
)  # fmt: skip
from matching.starter.places import THIS
from matching.starter.signature import prototype_of, shape_of
from symbols.neutral_names import split_name

_GHIDRA_TYPES = {
    "undefined8": "uint64_t", "undefined4": "uint32_t", "undefined2": "uint16_t",
    "undefined1": "uint8_t", "undefined": "uint8_t", "byte": "uint8_t",
    "uint": "unsigned int", "ushort": "unsigned short",
}  # fmt: skip
_GHIDRA_TYPE = re.compile(r"\b(" + "|".join(_GHIDRA_TYPES) + r")\b")
_MSVC_THISCALL = re.compile(r"@@[A-V][A-D]?E")
_WIDE_MEMBER = re.compile(r"^\?.*@@[A-X]E[A-D][A-Z]")  # its `this` is a 64-bit pointer
_UNSURE = re.compile(r"__opaque|unknown_\w+|/\* WARNING|halt_baddata|unaff_|in_[A-Z]{2,3}\b")


@dataclass(frozen=True)
class StarterResult:
    """`notes` say what the draft rests on. They are for the dossier: `source_code` is the file
    that a worker goes on with, and holds code only."""

    source_code: str
    provenance_sources: tuple[str, ...]
    confidence: float
    elapsed_ms: float
    notes: tuple[str, ...] = ()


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
    arch: str = "",
) -> StarterResult:
    """Fuse the sources. `symbols` maps the target build's addresses to mangled names, and `types`
    are lines of the project's headers, which declare the function and name its parameters. They may
    be cut to a dossier's size: `header` is then the text that the prototype is looked for in. How a
    function is called on `arch` tells which of a draft's parameters is which; empty is 32-bit x86."""
    start = time.perf_counter()
    indexed = symbols if isinstance(symbols, IndexedNames) else None
    symbols = dict(symbols or {})
    if zword_code and is_placeholder_pseudocode(zword_code):
        zword_code = None  # the disassembly says more
    display = pretty_name(symbol_name)
    class_name, _ = split_name(display)
    arch = (arch or ("x86_64" if _WIDE_MEMBER.search(symbol_name) else "x86_32")).lower()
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
    zword_tag = f"zword:{ZWORD_VERSION}"
    used.append(zword_tag if base == "zword" else base)
    if ghidra_code and zword_code:
        used.append(zword_tag)
        confidence += 0.05
    unsure = base != "disassembly" and bool(_UNSURE.search(code))
    code, aside = masked(code)  # a word in a comment or a literal is no parameter, no type and no address
    if base != "disassembly":
        code = _GHIDRA_TYPE.sub(lambda m: _GHIDRA_TYPES[m[1]], code)
    prototype = prototype or drafted_prototype(symbol_name, display, code, arch)
    if base != "disassembly":
        if prototype is None:
            shape = shape_of(symbol_name) if symbol_name.startswith("?") else None
            if shape:  # the mangled name says; a decompiler only guesses
                member = bool(class_name) and shape.is_member
            elif symbol_name.startswith("?"):
                member = bool(class_name) and bool(_MSVC_THISCALL.search(symbol_name))
            else:
                is_static = re.search(r"\bstatic\b", code.partition("(")[0])
                member = bool(class_name) and ("__thiscall" in code or arch != "x86_32" and not is_static)
            given = parameter_places(code, symbol_name, reference_name, member, arch)
            if member and arch == "x86_32":
                code = give_this(code, bool(shape and shape.code in ("A", "G")))
            elif member:
                receiver = next((name for name, (at, _) in given.items() if at == THIS), "")
                if receiver:
                    code = give_this(code, receiver=receiver)
            known = declared_names(types, display, None if parameters is None else len(parameters))
            code = name_parameters(code, known, parameters or (), local_names or {}, given, arch)
        own = re.compile(rf"\b(?:FUN_|sub_)0*{va:x}\b", re.IGNORECASE)
        code = name_places(own.sub(lambda _: display, code), symbols)
        confidence -= 0.15 if unsure else 0.0
    code = restored(code, aside)
    if prototype is not None:  # last, as nothing above may touch the words of a header
        code = with_prototype(code, prototype, local_names or {}, parameters or (), name_for, arch)
    if symbols:
        used.append("symbols")

    notes = [f"Unverified draft from {base}: {display} ({build_id or 'target'} @ 0x{va:08X})."]
    if indexed is not None and base != "disassembly" and prototype is None:
        code = indexed.typed(va, code)
        notes.append("Indexed signatures, return types and inferred layouts are hypotheses.")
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
