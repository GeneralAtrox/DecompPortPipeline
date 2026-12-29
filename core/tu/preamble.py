"""Split matched C/C++ starters without rewriting the spelling of their function bodies."""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from core.cxx.c_phases import without_comments
from .preamble_scan import StitchConflictError, _LEX, _pragmas, _scan, spans


@dataclass(frozen=True)
class IncludeDirective:
    raw: str
    target: str
    is_system: bool

    @property
    def key(self) -> tuple[bool, str]:
        return self.is_system, self.target


@dataclass(frozen=True)
class TopLevelDecl:
    kind: str
    name: str
    text: str
    normalized: str


@dataclass(frozen=True)
class StitchInput:
    fn_id: str
    va: int
    source: str
    build_tag: str = field(default="", kw_only=True)


@dataclass(frozen=True)
class ParsedFragment:
    fn_id: str
    va: int
    includes: tuple[IncludeDirective, ...]
    pragmas: tuple[str, ...]
    preamble_decls: tuple[TopLevelDecl, ...]
    body: str
    checks: tuple[TopLevelDecl, ...] = ()


@dataclass(frozen=True)
class StitchedSource:
    text: str
    ordered_fn_ids: tuple[str, ...]
    includes: tuple[str, ...]
    hoisted_decls: tuple[str, ...]


_TAG = re.compile(r"(struct|class|union|enum(?:\s+(?:class|struct))?)\s+(\w+)\b")
_NAME = re.compile(r"(\w+)\s*(?:\[[^]]*\]\s*)*;$")
_POINTER = re.compile(r"\(\s*\*\s*(\w+)\s*\)")
_FUNCTION = re.compile(r"(\w+)\s*(\(.*\))\s*(?:noexcept\s*)?;$", re.S)


def _normalize(text):
    """Collapse layout outside literals only. A macro's '(' must touch its name."""
    literals = []

    def protect(m):
        if m[0].startswith(("//", "/*")):
            return " "
        literals.append(m[0])
        return f"\0{len(literals) - 1}\0"

    code = " ".join(_LEX.sub(protect, text).split())
    code = re.sub(r"^(?:#|%:)\s*define\s+", "#define ", code)
    if not code.startswith("#define "):
        code = re.sub(r"\s*([{};(),\[\]])\s*", r"\1", code)
    return re.sub(r"\0(\d+)\0", lambda m: literals[int(m[1])], code)


def _prototype(code):
    match = _FUNCTION.search(code)
    if match and match.start() and not re.search(r"[=;{}(]", code[:match.start()]):
        if not re.match(r"\(\s*\*", match[2]):
            return match


def _classify(code):
    if tag := _TAG.match(code):
        if re.match(r"\s*(?:;|:|\{|final\b)", code[tag.end():]):
            return "type", tag[2]
    if alias := re.match(r"using\s+(\w+)\s*=", code):
        return "typedef", alias[1]
    if prefix := re.match(r"(typedef|extern|static)\b", code):
        name = _prototype(code) or _POINTER.search(code) or _NAME.search(code)
        if name:
            return ("static_var" if prefix[1] == "static" else prefix[1]), name[1]
    if match := _prototype(code):
        return "extern", match[1]
    return "function_or_other", ""


def parse_fragment(fn_id: str, va: int, source: str, *,
                   allow_pragmas: frozenset[str] = frozenset()) -> ParsedFragment:
    if not source.strip():
        raise StitchConflictError("empty_source", "", (fn_id,), "empty fragment")
    logical, mask, offsets = _scan(source)
    pragmas, scopes = _pragmas(fn_id, logical, mask, allow_pragmas)
    includes, decls, body = [], [], []
    cursor, checks = 0, []
    for m, left, right, movable, top_level in spans(fn_id, mask, scopes):
        token, directive = m[0], m[1]
        raw = source[offsets[left]:offsets[right]].strip()
        code = logical[left:right]
        if token == "}":
            # A linkage block containing just prototypes has the same linkage
            # as individual declarations. Leave definitions and nested scopes intact.
            block = re.fullmatch(r'extern\s*"C"\s*\{([^{}#]+)\}', without_comments(code, _LEX), re.S)
            if not block:
                continue
            parts = block[1].strip().split(";")
            if parts[-1] or not all(part.strip() for part in parts[:-1]):
                continue
            linkage = []
            for part in parts[:-1]:
                text = 'extern "C" ' + part.strip().removeprefix("extern ") + ";"
                kind, name = _classify(text)
                if not name:
                    break
                linkage.append(TopLevelDecl(kind, name, text, _normalize(text)))
            if len(linkage) != len(parts) - 1:
                continue
            (decls if movable else checks).extend(linkage)
        elif directive == "include":
            if not movable:
                continue
            target = without_comments(logical[m.start(2):right], _LEX).strip()
            if not re.fullmatch(r'"[^"]+"|<[^>]+>', target):
                continue
            includes.append(IncludeDirective(raw, target[1:-1], target.startswith("<")))
        else:
            if directive in ("define", "undef"):
                kind, name = directive, re.match(r"\s*(\w*)", m[2])[1]
            else:
                declaration = mask[left:right]
                tagged = re.sub(r"^typedef\s+", "", declaration)
                if (tag := _TAG.match(tagged)) and "{" in tagged and "}" in tagged:
                    end = declaration.rindex("}") + 1
                    if tagged != declaration or declaration[end:].strip() != ";":
                        start = len(declaration) - len(tagged)
                        text = code[start:end] + ";"
                        checks.append(TopLevelDecl("type", tag[2], text, _normalize(text)))
                        if tagged == declaration:
                            continue
                if declaration.startswith("typedef") and "}" in declaration:
                    declaration = "typedef " + declaration.rpartition("}")[2]
                kind, name = _classify(declaration)
                if not top_level and kind == "extern":
                    continue
            if not name or kind == "static_var":
                continue
            record = TopLevelDecl(kind, name, raw, _normalize(code))
            (decls if movable else checks).append(record)
        if not movable:
            continue
        body.append(source[cursor:offsets[left]])
        cursor = offsets[right]
    body.append(source[cursor:])
    return ParsedFragment(fn_id, va, tuple(includes), pragmas, tuple(decls), "".join(body).strip(), tuple(checks))


def _integer(match):
    words = match[0].split()
    size = " ".join(w for w in words if w in ("long", "short"))
    return ("unsigned " if "unsigned" in words else "") + (size or "int")


def _parameters(match):
    """Compare ordinary prototype parameters without their optional names or defaults."""
    params = []
    for arg in match[2][1:-1].split(","):
        arg = arg.partition("=")[0].strip()
        arg = _POINTER.sub("(*)", arg)
        if name := re.fullmatch(r"(.+?[\s*&])(\w+)", arg):
            prefix = name[1].strip()
            if (prefix not in {"const", "volatile", "struct", "class", "enum", "union"}
                    and name[2] not in {"int", "long", "short", "char", "double", "const", "volatile"}):
                arg = prefix
        arg = re.sub(r"\b(?:signed|unsigned|long|short|int)(?:\s+(?:signed|unsigned|long|short|int))*\b"
                     r"(?!\s+(?:char|double)\b)", _integer, arg)
        params.append(re.sub(r"\s*([*&])\s*", r"\1", arg))
    return [] if params in (["void"], [""]) else params


def _overloads(a, b):
    if any(re.match(r'extern\s*"C"', text) for text in (a, b)):
        return False
    first, second = _prototype(a), _prototype(b)
    return first and second and _parameters(first) != _parameters(second)


def _compatible_forward(a, b):
    if ("{" in a) == ("{" in b):
        return False
    forward, full = (b, a) if "{" in a else (a, b)
    if _TAG.match(forward)[1] != _TAG.match(full)[1]:
        return False
    if forward.startswith("enum "):
        return forward[:-1].strip() == full.partition("{")[0].strip()
    return True


def _merge(fragments, language, *, check=False):
    seen, ordered = {}, []
    for fragment in fragments:
        records = fragment.preamble_decls + (fragment.checks if check else ())
        for decl in records:
            kind = "define" if decl.kind == "undef" else decl.kind
            group = seen.setdefault((kind, decl.name), [])
            for position, index in enumerate(group):
                old, owner = ordered[index]
                a, b = old.normalized, decl.normalized
                if a == b:
                    break
                if decl.kind == "type" and _compatible_forward(a, b):
                    if "{" in b:
                        group[position] = len(ordered)
                        ordered.append((decl, fragment.fn_id))
                    break
                if decl.kind == "extern" and language != "c" and _overloads(a, b):
                    continue
                reason = "macro_conflict" if kind == "define" else "odr_" + kind
                raise StitchConflictError(reason, decl.name, (owner, fragment.fn_id), f"{a} vs {b}")
            else:
                group.append(len(ordered))
                ordered.append((decl, fragment.fn_id))
    return tuple(decl.text for decl, _ in ordered)


def assemble_tu_source(inputs: Sequence[StitchInput], *, address_build_tag: str = "",
                       allow_pragmas: frozenset[str] = frozenset(), language: str = "cpp") -> StitchedSource:
    if not inputs:
        raise StitchConflictError("empty_source", "", (), "no fragments")
    units = sorted(inputs, key=lambda unit: unit.va)
    for a, b in zip(units, units[1:]):
        if a.va == b.va:
            raise StitchConflictError("duplicate_va", f"{a.va:08x}", (a.fn_id, b.fn_id), "same VA")
    fragments = [parse_fragment(u.fn_id, u.va, u.source, allow_pragmas=allow_pragmas) for u in units]
    headers = {}
    for fragment in fragments:
        for include in fragment.includes:
            headers.setdefault(include.key, include.raw)
    includes = tuple(headers.values())
    _merge(fragments, language, check=True)
    decls = _merge(fragments, language)
    sections = ["\n".join(includes), "\n".join(decls)]
    for fragment in fragments:
        body = fragment.body
        label = f"// {address_build_tag} {fragment.va:08x}"
        if address_build_tag and body.splitlines()[:1] != [label]:
            body = label + "\n" + body
        sections.append(body)
    text = "\n\n".join(filter(None, sections)) + "\n"
    return StitchedSource(text, tuple(f.fn_id for f in fragments), includes, decls)
