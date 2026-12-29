"""Split matched C/C++ starters without rewriting the spelling of their function bodies."""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from core.cxx.c_phases import _LEXERS, replace_trigraphs, without_comments


class StitchConflictError(ValueError):
    def __init__(self, kind: str, symbol: str, units: tuple[str, ...], detail: str):
        self.kind, self.symbol, self.units, self.detail = kind, symbol, units, detail
        super().__init__(f"{kind} {symbol} in {', '.join(units)}: {detail}")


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


@dataclass(frozen=True)
class StitchedSource:
    text: str
    ordered_fn_ids: tuple[str, ...]
    includes: tuple[str, ...]
    hoisted_decls: tuple[str, ...]


# Map logical positions back to physical spans, including CRLF and continued lines.
_PHASE = re.compile(r"(?:\\|\?\?/)[ \t\v\f]*\r?\n|\r\n?|\?\?[=/'()!<>-]")
_LEX = _LEXERS[-1]  # includes delimited raw strings
_PP = re.compile(r"(?m)^[^\S\n]*(?:#|%:)[^\S\n]*(\w*)(.*)")
_OPERATOR = re.compile(r'\b(?:__pragma|_Pragma)\b(?:\s*\(\s*(?:L?"[^"]*"|\w+\s*\([^()]*\))\s*\))?')
_TAG = re.compile(r"(struct|class|union|enum(?:\s+(?:class|struct))?)\s+(\w+)\b")
_NAME = re.compile(r"(\w+)\s*(?:\[[^]]*\]\s*)*;$")
_POINTER = re.compile(r"\(\s*\*\s*(\w+)\s*\)")
_FUNCTION = re.compile(r"(\w+)\s*(\(.*\))\s*(?:noexcept\s*)?;$", re.S)


def _scan(source):
    pieces, offsets, start = [], [], 0
    for m in _PHASE.finditer(source):
        pieces.append(source[start:m.start()])
        offsets.extend(range(start, m.start()))
        if not m[0].endswith("\n") or m[0] == "\r\n":
            pieces.append("\n" if m[0].startswith("\r") else replace_trigraphs(m[0]))
            offsets.append(m.start())
        start = m.end()
    offsets.extend(range(start, len(source) + 1))
    logical = "".join(pieces) + source[start:]

    def mask(m):
        if m[0].startswith(("//", "/*")):
            return " " * len(m[0])
        return '"' + "_" * (len(m[0]) - 2) + '"'

    return logical, _LEX.sub(mask, logical), offsets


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


def _classify(code):
    if tag := _TAG.match(code):
        if re.match(r"\s*(?:;|:|\{|final\b)", code[tag.end():]):
            return "type", tag[2]
    if alias := re.match(r"using\s+(\w+)\s*=", code):
        return "typedef", alias[1]
    if prefix := re.match(r"(typedef|extern|static)\b", code):
        name = _POINTER.search(code) or _FUNCTION.search(code) or _NAME.search(code)
        if name:
            return ("static_var" if prefix[1] == "static" else prefix[1]), name[1]
    return "function_or_other", ""


def _pragmas(fn_id, logical, mask, allowed):
    """Check every branch, including inactive ones. Return spans where moving code is unsafe."""
    stack, branches, pragmas, scopes = [], [], [], []
    events = sorted([*_PP.finditer(mask), *_OPERATOR.finditer(mask)], key=lambda m: m.start())
    directive_end = -1
    for m in events:
        directive = m[1] if m.re is _PP else None
        if directive is not None:
            directive_end = m.end()
        raw = logical[m.start():m.end()].strip()
        if directive in ("if", "ifdef", "ifndef"):
            branches.append((m.start(), False))
        elif directive in ("elif", "else", "endif"):
            if not branches or (branches[-1][1] and directive != "endif"):
                raise StitchConflictError("unbalanced_pp", directive, (fn_id,), raw)
            branches.pop()
            if directive != "endif":
                branches.append((m.start(), directive == "else"))
        elif directive in ("pragma", None):
            pragmas.append(raw)
            arg = without_comments(logical[m.start(2):m.end()], _LEX) if directive else (
                without_comments(raw, _LEX).partition("(")[2].rstrip()[:-1].strip()
            )
            if raw.startswith("_Pragma"):
                arg = arg.removeprefix("L").strip('"')
            head = re.match(r"\s*(\w*)", arg)[1]
            if head and head in allowed:
                scopes.append((m.start(), m.end()))
                continue
            # A macro definition does not execute its operators here. Its uses may
            # push zero or many times, so they cannot balance an adjacent pop.
            if directive is None and m.start() < directive_end:
                raise StitchConflictError("pragma_bleed", head, (fn_id,), raw)
            pair = re.fullmatch(r"\s*(pack|warning)\s*\(\s*(push|pop)\s*(?:,\s*([0-9]+)\s*)?\)\s*", arg)
            if pair and pair[2] == "push":
                stack.append((head, tuple(branches), m.start()))
            elif pair and not pair[3] and stack and stack[-1][:2] == (head, tuple(branches)):
                scopes.append((stack.pop()[2], m.end()))
            else:
                raise StitchConflictError("pragma_bleed", head, (fn_id,), raw)
    if branches:
        raise StitchConflictError("unbalanced_pp", "#if", (fn_id,), "missing #endif")
    if stack:
        raise StitchConflictError("pragma_bleed", stack[-1][0], (fn_id,), "missing pop")
    return tuple(pragmas), scopes


def parse_fragment(fn_id: str, va: int, source: str, *,
                   allow_pragmas: frozenset[str] = frozenset()) -> ParsedFragment:
    if not source.strip():
        raise StitchConflictError("empty_source", "", (fn_id,), "empty fragment")
    logical, mask, offsets = _scan(source)
    pragmas, scopes = _pragmas(fn_id, logical, mask, allow_pragmas)
    includes, decls, body = [], [], []
    start = cursor = depth = conditional = 0
    blocked = False
    tokens = re.compile(_PP.pattern + r"|[{}();\[\]]")
    for m in tokens.finditer(mask):
        token, directive = m[0], m[1]
        if directive is not None:
            if conditional:
                conditional += int(directive in ("if", "ifdef", "ifndef")) - int(directive == "endif")
                if not conditional and not blocked:
                    start = m.end()
                continue
            conditional = int(directive in ("if", "ifdef", "ifndef"))
            if depth or mask[start:m.start()].strip():
                blocked = True
                continue
            start = m.end()
            if conditional or directive not in ("include", "define"):
                continue
            left, right = m.start(), m.end()
        elif conditional:
            continue
        else:
            depth += int(token in ("{", "(", "[")) - int(token in ("}", ")", "]"))
            if depth or token not in (";", "}"):
                continue
            if token == "}":
                # In a C typedef the declarator follows the complete tag body.
                if re.match(r"\s*typedef\b", mask[start:m.start()]) or re.match(r"\s*;", mask[m.end():]):
                    continue
            left, right = start, m.end()
            start = right
            if blocked:
                blocked = False
                continue
        if any(a < right and left < b for a, b in scopes):
            continue
        left += len(mask[left:right]) - len(mask[left:right].lstrip())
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
            decls.extend(linkage)
        elif directive == "include":
            target = without_comments(logical[m.start(2):right], _LEX).strip()
            if not re.fullmatch(r'"[^"]+"|<[^>]+>', target):
                continue
            includes.append(IncludeDirective(raw, target[1:-1], target.startswith("<")))
        else:
            if directive == "define":
                kind, name = "define", re.match(r"\s*(\w*)", m[2])[1]
            else:
                declaration = mask[left:right]
                if declaration.startswith("typedef") and "}" in declaration:
                    declaration = "typedef " + declaration.rpartition("}")[2]
                kind, name = _classify(declaration)
            if not name or kind == "static_var":
                continue
            decls.append(TopLevelDecl(kind, name, raw, _normalize(code)))
        body.append(source[cursor:offsets[left]])
        cursor = offsets[right]
    body.append(source[cursor:])
    return ParsedFragment(fn_id, va, tuple(includes), pragmas, tuple(decls), "".join(body).strip())


def _parameters(match):
    """Compare ordinary prototype parameters without their optional names or defaults."""
    params = []
    for arg in match[2][1:-1].split(","):
        arg = arg.partition("=")[0].strip()
        if name := re.fullmatch(r"(.+?[\s*&])(\w+)", arg):
            prefix = name[1].strip()
            if (prefix not in {"const", "volatile", "struct", "class", "enum", "union"}
                    and name[2] not in {"int", "long", "short", "char", "double", "const", "volatile"}):
                arg = prefix
        params.append(re.sub(r"\s*([*&])\s*", r"\1", arg))
    return [] if params in (["void"], [""]) else params


def _overloads(a, b):
    if any(re.match(r'extern\s*"C"', text) or _POINTER.search(text) for text in (a, b)):
        return False
    first, second = _FUNCTION.search(a), _FUNCTION.search(b)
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


def _merge(fragments):
    seen, ordered = {}, []
    for fragment in fragments:
        for decl in fragment.preamble_decls:
            group = seen.setdefault((decl.kind, decl.name), [])
            for index in group:
                old, owner = ordered[index]
                a, b = old.normalized, decl.normalized
                if a == b:
                    break
                if decl.kind == "type" and _compatible_forward(a, b):
                    if "{" in b:
                        ordered[index] = decl, fragment.fn_id
                    break
                if decl.kind == "extern" and _overloads(a, b):
                    continue
                reason = "macro_conflict" if decl.kind == "define" else "odr_" + decl.kind
                raise StitchConflictError(reason, decl.name, (owner, fragment.fn_id), f"{a} vs {b}")
            else:
                group.append(len(ordered))
                ordered.append((decl, fragment.fn_id))
    return tuple(decl.text for decl, _ in ordered)


def assemble_tu_source(inputs: Sequence[StitchInput], *, address_build_tag: str = "",
                       allow_pragmas: frozenset[str] = frozenset()) -> StitchedSource:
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
    decls = _merge(fragments)
    sections = ["\n".join(includes), "\n".join(decls)]
    for fragment in fragments:
        body = fragment.body
        label = f"// {address_build_tag} {fragment.va:08x}"
        if address_build_tag and body.splitlines()[:1] != [label]:
            body = label + "\n" + body
        sections.append(body)
    text = "\n\n".join(filter(None, sections)) + "\n"
    return StitchedSource(text, tuple(f.fn_id for f in fragments), includes, decls)
