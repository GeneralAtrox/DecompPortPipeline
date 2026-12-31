"""Post-match cross-TU integration & inline-factorization audit gate.

Runs across a multi-TU wave or PR (and optional neighboring project sources) before publication:
1. Hard gate on brand-new `.h` files unless backed by binary `__FILE__`, real debug/RTTI/PEF class
   metadata, or explicit human approval (and never unbacked `*Inline.h`/`*Helpers.h`/`*Utils.h` or
   duplicate `*Constants.h` files).
2. Cross-TU inline/static helper factorization: detects identical non-trivial file-scope `static`
   or `inline` helper functions duplicated across TUs so they are placed directly in the owning
   class's existing header (and re-verified against PCH + all target builds).
3. Cross-TU duplicate file-scope constants: detects non-trivial file-scope `static`/`const`
   definitions repeated across multiple `.cpp` TUs so they are folded into a shared header.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath

from modes.mode_a.lint_shared_consts import (
    HeaderConstant,
    anonymous_namespaces,
    extract_file_constants,
    is_invented_helper_header,
)
from modes.mode_a.lint_text import Finding, blanked, functions, joined, line_of

_SOURCES = frozenset({".c", ".cc", ".cpp", ".cxx"})
_HEADERS = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl"})
_TOKEN = re.compile(r"[A-Za-z_]\w*|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?[fFuUlL]*|->|::|<<|>>|<=|>=|==|!=|&&|\|\||\S")
_KEYWORDS = frozenset({
    "alignas", "alignof", "asm", "auto", "bool", "break", "case", "catch", "char", "class",
    "const", "const_cast", "constexpr", "continue", "default", "delete", "do", "double",
    "dynamic_cast", "else", "enum", "explicit", "export", "extern", "false", "float", "for",
    "friend", "goto", "if", "inline", "int", "long", "mutable", "namespace", "new", "noexcept",
    "nullptr", "operator", "private", "protected", "public", "register", "reinterpret_cast",
    "return", "short", "signed", "sizeof", "static", "static_assert", "static_cast", "struct",
    "switch", "template", "this", "throw", "true", "try", "typedef", "typeid", "typename",
    "union", "unsigned", "using", "virtual", "void", "volatile", "while", "__forceinline",
    "__inline", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t",
    "uint64_t", "bool32_t", "size_t", "uintptr_t", "intptr_t", "NULL",
})
_HELPER_QUAL = re.compile(r"\b(?:static|inline|__inline|__forceinline)\b")
_PARAM_DECL = re.compile(r"\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:=[^,)]*)?$")
_LOCAL_DECL = re.compile(
    r"(?:^|[;{}])\s*(?:const\s+|volatile\s+|static\s+|register\s+|unsigned\s+|signed\s+|"
    r"struct\s+|class\s+|enum\s+)*[A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*(?:\s*[*&]+\s*|\s+)"
    r"([A-Za-z_]\w*)\s*(?:=|;|\[|\()"
)
_MIN_BODY_TOKENS = 16
_MIN_STATEMENTS = 2


@dataclass(frozen=True)
class HelperUnit:
    path: str
    name: str
    line: int
    signature: str


@dataclass(frozen=True)
class IntegrationReport:
    passed: bool
    findings: Mapping[str, tuple[Finding, ...]]

    @property
    def bans(self) -> tuple[tuple[str, Finding], ...]:
        return tuple(
            (path, item)
            for path, items in self.findings.items()
            for item in items
            if item.severity == "ban"
        )


def _norm_path(path: str) -> str:
    return PurePosixPath(path.replace("\\", "/")).as_posix().casefold().removeprefix("src/")


def _is_source(path: str) -> bool:
    return PurePosixPath(path.replace("\\", "/")).suffix.lower() in _SOURCES


def _is_header(path: str) -> bool:
    return PurePosixPath(path.replace("\\", "/")).suffix.lower() in _HEADERS


def _normalize_helper_body(params: str, body: str) -> str | None:
    """Alpha-rename parameters and local declarations so renamed copy-pastes hash identically."""
    inner = body[1:-1] if body.startswith("{") and body.endswith("}") else body
    if inner.count(";") < _MIN_STATEMENTS:
        return None
    raw_tokens = _TOKEN.findall(inner)
    if len(raw_tokens) < _MIN_BODY_TOKENS:
        return None
    param_text = params.strip()
    if param_text.startswith("(") and param_text.endswith(")"):
        param_text = param_text[1:-1]
    locals_seen: dict[str, str] = {}
    for part in param_text.split(","):
        if m := _PARAM_DECL.search(part.strip()):
            ident = m[1]
            if ident not in _KEYWORDS and ident not in locals_seen:
                locals_seen[ident] = f"$v{len(locals_seen)}"
    for m in _LOCAL_DECL.finditer(inner):
        ident = m[1]
        if ident not in _KEYWORDS and ident not in locals_seen:
            locals_seen[ident] = f"$v{len(locals_seen)}"
    out: list[str] = []
    for idx, tok in enumerate(raw_tokens):
        if tok in locals_seen and not (idx > 0 and raw_tokens[idx - 1] in (".", "->", "::")):
            out.append(locals_seen[tok])
        else:
            out.append(tok)
    return " ".join(out)


def _extract_local_helpers(text: str, path: str) -> list[HelperUnit]:
    if not _is_source(path):
        return []
    code = re.sub(r"(?m)^[ \t]*#.*$", "", blanked(joined(text)))
    regions = anonymous_namespaces(code)
    if not regions and not _HELPER_QUAL.search(code):
        return []
    found: list[HelperUnit] = []
    for fn in functions(code):
        if fn.scope in fn.records or "::" in fn.name:
            continue
        prev = max(code.rfind(";", 0, fn.offset), code.rfind("}", 0, fn.offset), code.rfind("{", 0, fn.offset))
        head = code[prev + 1 : fn.offset]
        if not _HELPER_QUAL.search(head) and not any(fn.offset in region for region in regions):
            continue
        if sig := _normalize_helper_body(fn.parameters, fn.body):
            found.append(HelperUnit(path, fn.name, line_of(code, fn.offset), sig))
    return found


def cross_tu_duplicate_helpers(
    sources: Mapping[str, str], neighbors: Mapping[str, str] | None = None
) -> dict[str, list[Finding]]:
    """Flag non-trivial `static`/`inline` helpers repeated across `>= 2` translation units."""
    by_sig: dict[str, list[HelperUnit]] = defaultdict(list)
    seen_paths: set[str] = set()
    for mapping in (sources, neighbors or {}):
        if mapping is not sources and not by_sig:
            break  # No changed helper to compare with the rest of the project.
        for path, text in mapping.items():
            norm = _norm_path(path)
            if norm in seen_paths or not _is_source(path):
                continue
            seen_paths.add(norm)
            for helper in _extract_local_helpers(text, path):
                by_sig[helper.signature].append(helper)
    out: dict[str, list[Finding]] = defaultdict(list)
    changed = set(sources)
    for items in by_sig.values():
        distinct = {item.path for item in items}
        if len(distinct) < 2:
            continue
        for item in items:
            if item.path not in changed:
                continue
            peers = ", ".join(sorted(p for p in distinct if p != item.path)[:3])
            out[item.path].append(Finding(
                "duplicate-cross-tu-helper",
                item.line,
                f"{item.name}: duplicated static/inline helper also in {peers}; "
                "move into the owning class's existing header and re-verify PCH + all builds",
            ))
    return dict(out)


def _const_key(item: HeaderConstant) -> tuple[str, object] | None:
    if not item.nontrivial:
        return None
    if item.ctor_key is not None:
        return ("ctor", item.ctor_key)
    if item.num_value is not None:
        return ("num", round(item.num_value, 6))
    return ("expr", item.expr_key) if item.expr_key else None


def cross_tu_duplicate_constants(
    sources: Mapping[str, str], neighbors: Mapping[str, str] | None = None
) -> dict[str, list[Finding]]:
    """Flag non-trivial TU-local constants duplicated across source files."""
    by_key: dict[tuple[str, object], list[HeaderConstant]] = defaultdict(list)
    seen_paths: set[str] = set()
    for mapping in (sources, neighbors or {}):
        if mapping is not sources and not by_key:
            break
        for path, text in mapping.items():
            norm = _norm_path(path)
            if norm in seen_paths or not _is_source(path):
                continue
            seen_paths.add(norm)
            for item in extract_file_constants(text, path):
                if key := _const_key(item):
                    by_key[key].append(item)
    out: dict[str, list[Finding]] = defaultdict(list)
    changed = set(sources)
    for items in by_key.values():
        distinct = {item.header for item in items}
        if len(distinct) < 2:
            continue
        for item in items:
            if item.header not in changed:
                continue
            peers = ", ".join(sorted(p for p in distinct if p != item.header)[:3])
            out[item.header].append(Finding(
                "duplicate-cross-tu-constant",
                item.line,
                f"{item.name}: repeated TU-local constant also defined in {peers}; "
                "fold into an existing shared header instead of duplicating per-TU",
            ))
    return dict(out)


def audit_integration(
    changed_files: Mapping[str, str],
    *,
    present_files: Collection[str] = (),
    header_evidence: Mapping[str, tuple[str, str]] | None = None,
    approved_new_headers: Collection[str] = (),
    neighbor_sources: Mapping[str, str] | None = None,
) -> IntegrationReport:
    """Post-match cross-TU integration & factorization audit for a PR/wave."""
    present = frozenset(_norm_path(p) for p in present_files)
    approved = frozenset(_norm_path(p) for p in approved_new_headers)
    evidence = {_norm_path(k): v for k, v in (header_evidence or {}).items()}
    findings: dict[str, list[Finding]] = defaultdict(list)

    for path in sorted(changed_files):
        if not _is_header(path):
            continue
        norm = _norm_path(path)
        if norm in present or norm in approved:
            continue
        ev = evidence.get(norm)
        pure = PurePosixPath(path.replace("\\", "/"))
        if ev is None:
            kind_note = "invented helper/inline/utils/constants header" if is_invented_helper_header(path) else "new header"
            findings[path].append(Finding(
                "unbacked-new-header",
                1,
                f"{path}: {kind_note} added without binary __FILE__, debug/RTTI/PEF class backing, "
                "or explicit human approval; edit the owning class's existing header instead",
            ))
            continue
        ev_kind, ev_text = ev
        if ev_kind not in {"__FILE__", "RTTI", "PEF"}:
            findings[path].append(Finding("unbacked-new-header", 1, f"{path}: unsupported evidence {ev_kind!r}"))
            continue
        if is_invented_helper_header(path) and ev_kind != "__FILE__":
            findings[path].append(Finding(
                "unbacked-new-header",
                1,
                f"{path}: invented *Inline/*Helpers/*Utils/*Constants header requires exact __FILE__ evidence",
            ))
            continue
        wanted = re.escape(pure.name) if ev_kind == "__FILE__" else rf"(?<![a-z]){re.escape(pure.stem)}(?![a-z])"
        if not re.search(wanted, ev_text.replace("\\", "/"), re.IGNORECASE):
            findings[path].append(Finding("unbacked-new-header", 1, f"{path}: {ev_kind} evidence does not match"))

    for source_map in (
        cross_tu_duplicate_helpers(changed_files, neighbor_sources),
        cross_tu_duplicate_constants(changed_files, neighbor_sources),
    ):
        for path, items in source_map.items():
            findings[path].extend(items)

    ordered = {
        path: tuple(dict.fromkeys(sorted(items, key=lambda one: (one.line, one.rule, one.text))))
        for path, items in sorted(findings.items())
        if items
    }
    passed = not any(item.severity == "ban" for items in ordered.values() for item in items)
    return IntegrationReport(passed, ordered)
