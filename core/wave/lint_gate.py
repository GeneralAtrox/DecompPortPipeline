"""Charter-grade C++03 review-lint acceptance gate for `dp.py wave`.

Runs after byte+relocation verification when `review_lint` is enabled, rejecting
byte-matching shortcuts (raw casts, placeholder names, inline `extern`, `#pragma`,
forbidden comments, magic literals, backward `goto`) and returning line diagnostics
so Subtier 6C can clean up the source on retry.
"""
from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass

from core.worker.sandbox import CheckResult

_ADDR_COMMENT = re.compile(
    r"^//[ \t]+[A-Z][A-Z0-9_]+[ \t]+(?:[0-9a-fA-F]{6,16}|null|inlined|purecall)"
    r"(?:[ \t]+\([^)]+\))?(?:[ \t]+[A-Z][A-Z0-9_]+[ \t]+(?:[0-9a-fA-F]{6,16}|null|inlined|purecall))*$"
)
_ENDIF_GUARD = re.compile(r"^#endif[ \t]+/\*[ \t]*[A-Z0-9_]+_H[ \t]*\*/$")
_CAST_TYPES = (
    r"(?:const\s+)?(?:unsigned\s+|signed\s+)?"
    r"(?:u?int(?:8|16|32|64)_t|int|long|short|char|float|double|bool32_t)"
)

_CODE_CHECKS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pat, re.M), msg)
    for pat, msg in (
        (r"(?:==|!=)\s*[01]\b(?!\.)", "compare with 0/1: use true/false or an enumerator"),
        (r"\breturn\s+[01]\s*;", "return 0/1: return true/false for booleans or name the value"),
        (r"\b(?:TRUE|FALSE)\b", "TRUE/FALSE: use true/false"),
        (r"(?<!&)&=?\s*(?:0x[0-9a-fA-F]+|\d+)\b(?!\.)", "literal bit mask: use a named flag"),
        (r"(?:<<|>>)=?\s*\d+", "shift by a literal: use a named bitfield or flag"),
        (
            r"\b(?:0x7fffffff|0xffffffff|0x80000000|2147483647|4294967295|0xff|0xffff)\b",
            "sentinel/max literal: name the constant",
        ),
        (
            r"\b(?:0\.78539|1\.57079|3\.14159|6\.28318|0\.01745|57\.2957|0\.31830|0\.15915)\d*",
            "pi-derived literal: use an existing pi constant",
        ),
        (r"\bfield_0x|\bparam_\d|\bfn_[0-9A-Fa-f]{6,}|\b(?:lbl|data)_[0-9A-Fa-f]{6,}", "placeholder name"),
        (r"\b(?:FUN|DAT|PTR|LAB|sub|unk|loc|off|byte|word|dword|flt)_[0-9a-fA-F]{4,}\b", "disassembler placeholder"),
        (r"\b[a-z]Var\d+\b|\b(?:local|in|stack)_[0-9a-fA-F]+\b", "decompiler local placeholder"),
        (r"\b[A-Za-z]\w*_(?:0x)?[0-9a-fA-F]{6,8}\b", "address-suffixed name"),
        (r"\b(?!field_)[A-Za-z_]\w*0x[0-9a-fA-F]{2,}\b", "offset embedded in name"),
        (rf"\(\s*{_CAST_TYPES}\s*\)\s*(?!const\b)[\w(]", "C scalar cast"),
        (
            r"\(\s*(?:[\w:]+\s+)*[\w:]+(?:\s*<[^;{}()]*>)?\s*(?:\*\s*(?:(?:const|volatile)\s*)?)+\)\s*[\w(*&@]",
            "C pointer cast",
        ),
        (r"\b(?:reinterpret|const|static|dynamic)_cast\s*<", "C++ cast"),
        (r"\b(?:u?int(?:8|16|32|64)_t|int|long|short|char|float|double|bool32_t)\s*\(", "functional cast"),
        (r"\bthis\s*-\s*(?:this\s*->\s*)?GetInfo\s*\(|\bthis\s*[+-]\s*(?:0[xX])?\d", "raw this arithmetic"),
        (
            r"(?:\*\s*\)|\b(?:reinterpret|const|static)_cast\s*<[^;{}]*\*>)[^;{}]*?[+-]\s*0[xX][\da-fA-F]+",
            "raw cast pointer offset",
        ),
        (r"\b(?:[av]\d+|result|(?:UNKNOWN|DUMMY)_\d+|(?i:unk|pad|gap)\w*|arg\d\w*|[mg]_\w+)\b", "placeholder/prefixed name"),
        (r"\b(?:auto|nullptr|__LINE__|__FILE__)\b|^[ \t]*#[ \t]*line\b", "forbidden language feature or source macro"),
        (r"^[ \t]*#[ \t]*define[ \t]+(?:(?:\w+_)?SHIFT\b|\w+[ \t]+[^\n]*?(?:\b\d|\.\d|<<|>>))", "magic constant in #define"),
    )
)
_CPP_PRAGMA = re.compile(r"^[ \t]*#[ \t]*pragma\b", re.M)
_CPP_EXTERN = re.compile(r"\bextern\b")
_LABEL = re.compile(r"(?:^|[;{}:])\s*([A-Za-z_]\w*)\s*:(?!:)", re.M)
_GOTO = re.compile(r"\bgoto\s+(\w+)\s*;")
_MAX_REPORTED = 12


@dataclass(frozen=True)
class _Lexed:
    code: str
    lines: tuple[str, ...]
    comments: tuple[tuple[int, int, str], ...]

    def line_of(self, offset: int) -> int:
        return self.code.count("\n", 0, offset) + 1


def _lex(text: str) -> _Lexed:
    """Mask strings, char literals, and comments while preserving exact line numbers."""
    n = len(text)
    out: list[str] = []
    comments: list[tuple[int, int, str]] = []
    i = 0
    line = 1
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            start_line = line
            end = text.find("\n", i)
            if end < 0:
                end = n
            tok = text[i:end]
            comments.append((start_line, start_line, tok))
            out.append(" " * len(tok))
            i = end
            continue
        if ch == "/" and nxt == "*":
            start_line = line
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            tok = text[i:end]
            nl = tok.count("\n")
            comments.append((start_line, start_line + nl, tok))
            out.append("".join("\n" if c == "\n" else " " for c in tok))
            line += nl
            i = end
            continue
        if ch in ('"', "'"):
            quote = ch
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    if text[j + 1] == "\n":
                        line += 1
                    j += 2
                    continue
                if text[j] == quote:
                    j += 1
                    break
                if text[j] == "\n":
                    line += 1
                    break
                j += 1
            tok = text[i:j]
            out.append("".join("\n" if c == "\n" else " " for c in tok))
            i = j
            continue
        if ch == "\n":
            line += 1
        out.append(ch)
        i += 1
    return _Lexed("".join(out), tuple(text.splitlines()), tuple(comments))


def check_source_lint(
    source: str, *, work_symbol: str = "", allow_extern: bool = False, is_cpp: bool = True
) -> list[tuple[int, str]]:
    """Return sorted (line_no, reason) lint hits for a candidate source."""
    text = source.replace(work_symbol, "TargetFunction") if work_symbol else source
    lexed = _lex(text)
    hits: set[tuple[int, str]] = set()

    for first, last, tok in lexed.comments:
        orig = lexed.lines[first - 1].strip() if 0 < first <= len(lexed.lines) else ""
        if first == last and (
            _ADDR_COMMENT.fullmatch(orig)
            or tok.strip() in ("// clang-format on", "// clang-format off")
            or (tok.strip() == "//" and orig != "//")
            or _ENDIF_GUARD.fullmatch(orig)
        ):
            continue
        hits.add((first, "forbidden source commentary"))

    checks = list(_CODE_CHECKS)
    if is_cpp:
        checks.append((_CPP_PRAGMA, "#pragma in implementation"))
        if not allow_extern:
            checks.append((_CPP_EXTERN, "extern in implementation"))

    for pat, msg in checks:
        for match in pat.finditer(lexed.code):
            hits.add((lexed.line_of(match.start()), msg))

    labels: dict[str, int] = {}
    for match in _LABEL.finditer(lexed.code):
        labels.setdefault(match[1], lexed.line_of(match.start(1)))
    for match in _GOTO.finditer(lexed.code):
        ln = lexed.line_of(match.start())
        target = labels.get(match[1])
        if target is not None and target <= ln:
            hits.add((ln, "backward goto"))

    return sorted(hits)


def lint_refusal(
    source: bytes, *, work_symbol: str = "", allow_extern: bool = False, is_cpp: bool = True
) -> str | None:
    """Return a diagnostic refusal string if `source` has review-lint hits, else None."""
    text = source.decode("utf-8", "surrogateescape")
    hits = check_source_lint(text, work_symbol=work_symbol, allow_extern=allow_extern, is_cpp=is_cpp)
    if not hits:
        return None
    lines = [f"L{ln}: {msg}" for ln, msg in hits[:_MAX_REPORTED]]
    if len(hits) > _MAX_REPORTED:
        lines.append(f"... (+{len(hits) - _MAX_REPORTED} more lint hits)")
    return f"review-lint rejected ({len(hits)} hit(s)):\n" + "\n".join(lines)


def apply_lint_gate(
    found: CheckResult, source: bytes, *, work_symbol: str = "", allow_extern: bool = False
) -> CheckResult:
    """Refuse acceptance of a byte-verified match that fails charter review-lint."""
    if not found.verified:
        return found
    refusal = lint_refusal(source, work_symbol=work_symbol, allow_extern=allow_extern)
    if not refusal:
        return found
    detail = f"{found.detail}\n{refusal}".strip() if found.detail else refusal
    return dataclasses.replace(found, verified=False, cfg_matches=False, memo_entries=(), detail=detail)
