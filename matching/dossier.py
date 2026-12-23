"""The packet a worker reads about one function, never over 12 KB of UTF-8.

The metadata header is always whole. The other sections share what is left: each has a reserved
part, unused room goes to the more useful sections first, and a cut is always said.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Collection, Iterator, Mapping, Sequence

from arch import get_adapter
from core.broker import BrokerAnalysis
from core.header_parse import closing_brace, squeeze, without_comments
from matching.cxx_source import FunctionSource, SourceError
from matching.starter import StarterResult, name_places, pretty_name, synthesize_starter

MAX_DOSSIER_BYTES = 12 * 1024
MIN_DOSSIER_BYTES = 2 * 1024
MAX_LINE_BYTES = 400
MAX_NAME_BYTES = 400
MAX_BUILDS = 16
# section -> reserved share of the room after the header; listed by claim on unused room
_SHARES = {
    "starter": 0.36, "reference": 0.18, "context": 0.13, "disassembly": 0.22, "idioms": 0.11,
}  # fmt: skip
_ORDER = ("idioms", "disassembly", "starter", "reference", "context")
_TITLES = {
    "idioms": ("## Idioms & Golden Neighbors", "cpp"),
    "disassembly": ("## Disassembly", "asm"),
    "starter": ("## Starter", "cpp"),
    "reference": ("## Reference build", ""),
    "context": ("## Context", ""),
}
_NOTE_ROOM = 48
MAX_IDIOM_BYTES = 1200  # of the section on style, whatever room is left
MAX_STYLE_BYTES = 500
SHARED_STYLE_BYTES = 360  # of the style card where there are neighbours or hints beside it
MAX_NEIGHBOR_BYTES = 450
HINT_ROOM = 270  # that neighbours leave to the inline functions and macros
MAX_HINT_BYTES = 150
MAX_NEIGHBORS = 2
MAX_NEIGHBORS_READ = 24
MAX_ACCESSORS = 6
# A number on its own: `0x24(r1)` and `-0x10` are distances from a register.
_ADDRESS = re.compile(r"(?<![\w.+-])0x[0-9a-f]+(?![\w(])", re.IGNORECASE)


@dataclass(frozen=True)
class DossierInput:
    function_name: str
    vas: Mapping[str, int]  # build -> address
    twin_class: str = "unclustered"
    compiler: str = "unknown"
    mode_cap: str | None = None
    disassembly: Sequence[str] = ()
    starter: str = ""
    reference: str = ""
    callers: Sequence[str] = ()
    callees: Sequence[str] = ()
    vtable_slot: str | None = None
    source_file: str | None = None
    asserts: Sequence[str] = ()
    types: Sequence[str] = field(default_factory=tuple)  # lean header summary lines
    notes: Sequence[str] = ()  # what the starter rests on
    style: Sequence[str] = ()  # how the project writes; empty for what the compiler and types say
    neighbors: Sequence[str] = ()  # matched functions near this one, see `golden_neighbors`
    hints: Sequence[str] = ()  # inline functions and macros of the headers, the likeliest first


@dataclass(frozen=True)
class DossierPacket:
    markdown: str
    byte_size: int
    truncated_sections: tuple[str, ...]
    elapsed_ms: float


def annotate_disassembly(
    arch: str,
    code: bytes,
    va: int,
    names: Mapping[int, str] | None = None,
    max_lines: int = 160,
) -> list[str]:
    """One line per instruction, with the name of any address that has one."""
    lines = []
    rows = get_adapter(arch).disasm(code, va)
    while rows and rows[-1].mnemonic in ("nop", "int3"):  # alignment padding
        rows.pop()
    for insn in rows[:max_lines]:
        line = f"{va + insn.offset:08X}  "
        line += f"{insn.mnemonic} {insn.op_str}".rstrip()
        found = (names.get(int(word, 16)) for word in _ADDRESS.findall(insn.op_str)) if names else ()
        if name := next(filter(None, found), None):
            line += f"  ; {name}"
        lines.append(line)
    if len(rows) > max_lines:
        lines.append(f"… {len(rows) - max_lines} more instructions")
    return lines


def _clip(text: str, limit: int) -> str:
    data = text.encode("utf-8", "replace")
    if len(data) <= limit:
        return data.decode("utf-8")
    return data[: limit - 3].decode("utf-8", "ignore") + "…"


def _size(lines: Sequence[str]) -> int:
    return sum(len(line.encode("utf-8")) + 1 for line in lines)


def _header(data: DossierInput) -> str:
    builds = list(data.vas.items())
    vas = ", ".join(f"{_clip(build, 32)}=0x{va:08X}" for build, va in builds[:MAX_BUILDS])
    if len(builds) > MAX_BUILDS:
        vas += f", … {len(builds) - MAX_BUILDS} more"
    return (
        f"# {_clip(data.function_name, MAX_NAME_BYTES)}\n\n"
        f"- Addresses: {vas or 'none'}\n"
        f"- Twin class: {_clip(data.twin_class, 64)}\n"
        f"- Compiler: {_clip(data.compiler, 128)}\n"
        f"- Mode cap: {_clip(data.mode_cap or 'none', 32)}\n"
    )


def _context_lines(data: DossierInput) -> list[str]:
    """The facts that are short come first, so that long call lists are what a cut takes."""
    lines = [f"starter: {text}" for text in data.notes]
    if data.vtable_slot:
        lines.append(f"vtable slot: {data.vtable_slot}")
    if data.source_file:
        lines.append(f"__FILE__: {data.source_file}")
    lines += [f"assert: {text}" for text in data.asserts]
    lines += [f"type: {text}" for text in data.types]
    lines += [f"caller: {name}" for name in data.callers]
    lines += [f"callee: {name}" for name in data.callees]
    return lines


def style_card(compiler: str, types: Sequence[str]) -> list[str]:
    """What a source of this compiler and these headers looks like, in a few lines."""
    seen = set(re.findall(r"\w+", " ".join(types)))
    lines = [
        "Members by name: no `(char*)this + 0x24`, no `self = this`, no `this->` without need.",
        "Name things by what they are: no uVar1, param_1, FUN_…, or addresses in names.",
        "No comments, no inline assembly, no `#pragma optimize`, no dummy declarations.",
    ]
    if compiler.startswith("msvc6"):
        lines.append("Visual C++ 6: a `for` variable stays in scope after its loop.")
    if compiler.startswith("mwcc"):
        lines.append("CodeWarrior: the order in which locals are declared decides their registers.")
    for kind, words in (("bool32_t", "true/false"), ("BOOL", "TRUE/FALSE"), ("bool", "true/false")):
        if kind in seen:
            lines.append(f"A {kind} is {words}, not 1/0.")
    return lines


_STOP = re.compile(r"""[;{}]|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'""")
_DIRECTIVE = re.compile(r"^[ \t]*#(?:\\\n|[^\n])*", re.MULTILINE)
_MACRO = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+\([^)\n]*\))((?:\\\n|[^\n])*)", re.MULTILINE)
_LABEL = re.compile(r"^(?:\s*(?:public|protected|private)\s*:(?!:))+")
_SCOPE = re.compile(r"\b(?:class|struct|union|namespace)\b\s*(?:[A-Z][A-Z0-9_]+\s+(?=\w))?(\w*)[^()=]*$")
_CALLED = re.compile(r"(?:(\w+)\s*::\s*)?(operator\s*(?:\(\s*\)|[^\s(]+(?:\s*\*)?)|~\s*\w+|\w+)\s*(?=\()")
_SPECIFIERS = re.compile(r"\b(?:inline|virtual|__inline|__forceinline)\s+")
_INITIALIZERS = re.compile(r"(\)\s*(?:const\s*)?):(?!:).*", re.DOTALL)


@dataclass(frozen=True)
class InlineFunction:
    """A function that has its body in a header. `signature` names its class."""

    scope: str
    signature: str
    body: str


def inline_functions(code: str) -> Iterator[InlineFunction]:
    """Every function with a body in declarations without comments, over however many lines."""
    code = _DIRECTIVE.sub(lambda found: " " * len(found[0]), code)
    start = at = 0
    around: list[str] = []
    while stop := _STOP.search(code, at):
        at = stop.end()
        if stop[0][0] in "\"'":
            continue
        head = _LABEL.sub("", code[start : stop.start()])
        if stop[0] == "{" and (scope := _SCOPE.search(head) or re.search(r'extern\s*"C"\s*()$', head)):
            around.append(scope[1])
        elif stop[0] == "{":
            close = closing_brace(code, stop.start())
            at, name = close + 1, _CALLED.search(head)
            if close == len(code):  # the text was cut
                return
            if not name or "=" in head[: name.start()] or re.search(r"\benum\b", head):
                continue  # the values of an enum or a variable, which end with a `;`
            scope = name[1] or next(filter(None, reversed(around)), "")
            head = _INITIALIZERS.sub(r"\1", head)
            if scope and not name[1]:
                head = f"{head[: name.start(2)]}{scope}::{head[name.start(2) :]}"
            yield InlineFunction(scope, _SPECIFIERS.sub("", squeeze(head)), squeeze(code[stop.end() : close]))
        elif stop[0] == "}":
            around = around[:-1]
        start = at


def inline_hint(one: InlineFunction) -> str:
    """The signature and how the body begins, on one line."""
    lead = _clip(one.signature, 100)
    return f"{lead} {{ {_clip(one.body, MAX_HINT_BYTES - len(lead.encode()) - 5)} }}" if one.body else f"{lead} {{}}"


def macro_hint(call: str, body: str) -> str:
    """`call` is the macro with its parameters."""
    return _clip(f"#define {call} {squeeze(body)}", MAX_HINT_BYTES)


def accessors(types: Sequence[str]) -> list[str]:
    """The inline functions and the macros with parameters that the lines on types hold."""
    text = without_comments("\n".join(types))
    found = [inline_hint(one) for one in inline_functions(text)]
    found += [macro_hint(*macro) for macro in _MACRO.findall(text)]
    return list(dict.fromkeys(found))[:MAX_ACCESSORS]


def golden_neighbors(
    source: str, target: str, matched: Collection[str], limit: int = MAX_NEIGHBOR_BYTES
) -> tuple[str, ...]:
    """Up to two short functions of a source file as examples for `target`. Only functions that
    are `matched` are taken; those of the same class first, then the longest that are not cut."""
    scope, found = target.rpartition("::")[0], []
    names = sorted(set(matched) - {target}, key=lambda name: (name.rpartition("::")[0] != scope, name))
    for name in names[:MAX_NEIGHBORS_READ]:
        try:
            function = FunctionSource(source, name)
        except (SourceError, StopIteration):
            continue
        code = function.span(function.first, function.end_at)
        if len(code.encode("utf-8")) <= limit:
            found.append((name.rpartition("::")[0] != scope, -len(code), code))
    return tuple(code for *_, code in sorted(found)[:MAX_NEIGHBORS])


def _idiom_lines(data: DossierInput) -> list[str]:
    """The style card, then whole neighbours, inline functions and macros as far as there is room.
    Neighbours leave some of it to the others."""
    hints = [[line] for line in dict.fromkeys([*data.hints, *accessors(data.types)])]
    neighbors = [["", *text.splitlines()] for text in data.neighbors[:MAX_NEIGHBORS]]
    lines, room = [], SHARED_STYLE_BYTES if hints or neighbors else MAX_STYLE_BYTES
    for text in data.style or style_card(data.compiler, data.types):
        line = f"// {text}"
        room -= len(line.encode("utf-8")) + 1
        if room >= 0:
            lines.append(line)
    room = MAX_IDIOM_BYTES - _size(lines)
    title = ["", "// Inline in the headers:"]
    kept = min(HINT_ROOM, sum(map(_size, hints[:MAX_ACCESSORS])) + _size(title)) if hints else 0
    for block in neighbors:
        if _size(block) <= room - kept:
            lines += block
            room -= _size(block)
    for block in hints:
        if _size([*title, *block]) <= room:
            lines += [*title, *block]
            room -= _size([*title, *block])
            title = []
    return lines


def _fit(lines: list[str], room: int) -> tuple[list[str], bool]:
    """Whole lines that fit in `room` bytes; a cut says how many lines are missing."""
    if _size(lines) <= room:
        return lines, False
    kept, used = [], _NOTE_ROOM
    for line in lines:
        used += len(line.encode("utf-8")) + 1
        if used > room:
            break
        kept.append(line)
    return [*kept, f"… [{len(lines) - len(kept)} lines truncated]"], True


def build_dossier(data: DossierInput, limit: int = MAX_DOSSIER_BYTES) -> DossierPacket:
    start = time.perf_counter()
    if not MIN_DOSSIER_BYTES <= limit <= MAX_DOSSIER_BYTES:
        raise ValueError(f"limit must be within {MIN_DOSSIER_BYTES}..{MAX_DOSSIER_BYTES}")
    raw = {
        "idioms": _idiom_lines(data),
        "disassembly": list(data.disassembly),
        "starter": data.starter.splitlines(),
        "reference": data.reference.splitlines(),
        "context": _context_lines(data),
    }
    bodies, cut = {}, set()
    for key, lines in raw.items():
        # A fence inside the text would end the section's own fence.
        lines = [line.replace("```", "'''") for text in lines for line in text.splitlines() or [""]]
        bodies[key] = [_clip(line, MAX_LINE_BYTES) for line in lines]
        if bodies[key] != lines:
            cut.add(key)
    header = _header(data)
    present = [key for key in _ORDER if bodies[key]]
    frames = {key: f"\n{_TITLES[key][0]}\n\n```{_TITLES[key][1]}\n```\n" for key in present}
    room = limit - len(header.encode()) - sum(len(frame.encode()) for frame in frames.values())
    room = max(room, 0)
    sizes = {key: _size(bodies[key]) for key in present}
    given = {key: min(sizes[key], int(room * _SHARES[key])) for key in present}
    spare = room - sum(given.values())
    for key in _SHARES:
        if key in given:
            extra = min(spare, sizes[key] - given[key])
            given[key] += extra
            spare -= extra
    parts = [header]
    for key in present:
        lines, was_cut = _fit(bodies[key], given[key])
        if was_cut:
            cut.add(key)
        title, language = _TITLES[key]
        parts.append(f"\n{title}\n\n```{language}\n" + "".join(f"{line}\n" for line in lines))
        parts.append("```\n")
    markdown = "".join(parts)
    size = len(markdown.encode("utf-8"))
    if size > limit:
        raise RuntimeError(f"dossier is {size} bytes, over the {limit} byte ceiling")
    return DossierPacket(
        markdown=markdown,
        byte_size=size,
        truncated_sections=tuple(key for key in _ORDER if key in cut),
        elapsed_ms=(time.perf_counter() - start) * 1000,
    )


def _reference_text(analysis: BrokerAnalysis, symbols: Mapping[int, str]) -> str:
    """The reference pseudocode with names, and unmodelled instructions counted, not listed."""
    if analysis.reference is None:
        return ""
    lines = name_places(analysis.reference.pseudocode, symbols).splitlines()
    kept = [line for line in lines if "__opaque(" not in line]
    if dropped := len(lines) - len(kept):
        kept.append(f"// {dropped} unmodelled instructions (mostly floating point) left out")
    return "\n".join(kept)


def prepare_function(
    analysis: BrokerAnalysis,
    symbol_name: str,
    *,
    build_id: str,
    arch: str,
    code: bytes,
    symbols: Mapping[int, str],
    ref_build_id: str = "",
    ref_name: str | None = None,
    reference_symbols: Mapping[int, str] | None = None,
    vas: Mapping[str, int] | None = None,
    facts: Mapping[str, object] | None = None,
) -> tuple[StarterResult, DossierPacket]:
    """Starter and dossier for one analysed function. `facts` are further DossierInput fields,
    such as twin_class, compiler, mode_cap, callers, vtable_slot, asserts and types."""
    va = analysis.va
    reference_symbols = reference_symbols or {}
    disassembly = annotate_disassembly(arch, code, va, symbols)
    strings = analysis.zword.strings if analysis.zword else ()
    starter = synthesize_starter(
        symbol_name,
        va,
        ghidra_code=analysis.ghidra_code,
        zword_code=analysis.zword.pseudocode if analysis.zword else None,
        reference_code=analysis.reference.pseudocode if analysis.reference else None,
        reference_name=ref_name,
        disassembly=disassembly,
        symbols=symbols,
        reference_symbols=reference_symbols,
        strings=strings,
        build_id=build_id,
        ref_build_id=ref_build_id,
        types=tuple((facts or {}).get("types", ())),
    )
    targets = dict.fromkeys(get_adapter(arch).extract_outgoing_refs(code, va))
    callees = [
        pretty_name(symbols[target]) if target in symbols else f"0x{target:08X}"
        for target in targets
    ]
    fields = {"callees": callees, **(facts or {})}
    packet = build_dossier(
        DossierInput(
            function_name=pretty_name(symbol_name),
            vas=vas or {build_id: va},
            disassembly=disassembly,
            starter=starter.source_code,
            notes=starter.notes,
            reference=_reference_text(analysis, reference_symbols),
            **fields,
        )
    )
    return starter, packet
