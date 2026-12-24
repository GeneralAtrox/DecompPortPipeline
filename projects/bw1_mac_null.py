"""Deterministic, fail-closed BW1 Mac `null`-vs-`inlined` enforcement gate.

Enforces Sandman's BW1 rule for `// BW1W... BW1M...` annotations:
  - `<8-hex-addr>`: standalone symbol/body exists in the Mac binary.
  - `inlined`: no standalone body in the Mac binary, and used/inlined at call sites in C++.
  - `null`: ONLY when the item cannot exist in that Mac build (Windows-only/post-Mac `#if`
    guard, Windows-only path, or pure virtual `purecall`).
"""
from __future__ import annotations

import ast
import operator
import re
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import NamedTuple

from modes.lint_text import Finding, blanked, comments, joined, line_of

HEADERS = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl"})
_SLOT = re.compile(r"\b(BW1(?:W(?:\d{3}|CI)|M(?:\d{3}|CI119))):?\s+(0x[0-9a-fA-F]{1,8}|[0-9a-fA-F]{8}|null|inlined|purecall)\b")
_PP = re.compile(r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b(.*)$")
_INLINE_KW = re.compile(r"\b(?:inline|__inline|__forceinline)\b")
_NON_SPACE = re.compile(r"\S")
_WIN_PATH_CAMEL = re.compile(
    r"(?<![A-Za-z])(?:Win32|Win64|WinMain|WinSock|Windows|DirectX|Direct3D|DirectDraw"
    r"|DirectSound|DirectInput|D3D\d*|DDraw|DSound|DInput|LHDLL|LHWin)(?![a-z])"
)
_WIN_PATH_SEG = frozenset("win32 win64 winmain winsock windows directx direct3d directdraw directsound directinput d3d ddraw dsound dinput lhdll lhwin".split())
_WIN_MACROS = frozenset("_WIN32 WIN32 _WIN64 WIN64 _WINDOWS WINDOWS __WIN32__ __WINDOWS__ _MSC_VER TARGET_LHDLL USE_WINDOWS_MESSAGEBOX __RADWIN__ __RADNT__".split())
_MAC_MACROS = frozenset("__APPLE__ MACOS _MACOS TARGET_OS_MAC __MACOS__ __MWERKS__ __RADMAC__ __RADMACOSX__".split())
_VERSION_INDEX = {"VERSION_BW1W100": 0, "VERSION_BW1W110": 1, "VERSION_BW1W120": 2, "VERSION_BW1W130": 3, "VERSION_BW1WCI": 4}
_NON_FUNC = re.compile(r"^\s*(?:typedef|using|friend|class|struct|union|enum|namespace|static_assert)\b")
_DECLSPEC = re.compile(r"__?declspec\s*\([^)]*\)")
_FN_NAME = re.compile(r"(?:operator\s*(?:\(\s*\)|\[\s*\]|(?:new|delete)\b(?:\s*\[\s*\])?|[^\s\w(]{1,3}|[A-Za-z_][\w:*& ]+?)|~?\s*[A-Za-z_]\w*)\s*$")
_AST_OPS = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge}
_CALL_PREFIX_BAD = frozenset("return delete new throw goto case else do".split())
_DEFINED = re.compile(r"\bdefined\s*\(\s*([A-Za-z_]\w*)\s*\)|\bdefined\s+([A-Za-z_]\w*)")
_DeclInfo = NamedTuple("_DeclInfo", [("start", int), ("end", int), ("line", int), ("is_func", bool), ("is_inline", bool), ("is_pure_virtual", bool), ("fn_name", str | None), ("enclosing_class", str | None)])
_Annotation = NamedTuple("_Annotation", [("line", int), ("win_slots", tuple[tuple[str, str], ...]), ("mac_slots", tuple[tuple[str, str], ...]), ("guards", tuple[str, ...]), ("decl", _DeclInfo | None)])


def is_windows_only_path(path: str) -> bool:
    """True if `path` names a Windows-only subsystem (Win32, DirectX, D3D, LHDLL, LHWin, etc.)."""
    return any(
        _WIN_PATH_CAMEL.search(part) or any(
            tok in _WIN_PATH_SEG or re.fullmatch(r"d3d\d+", tok)
            for tok in re.split(r"[^A-Za-z0-9]+", part.casefold())
        )
        for part in PurePosixPath(path.replace("\\", "/")).parts
    )


def _eval_pp(expr: str, version: int) -> bool | None:
    """Kleene 3-valued evaluation of `#if` `expr` in a Mac build at `version` (0..4)."""
    text = _DEFINED.sub(lambda m: m[1] or m[2], expr)
    text = re.sub(r"!(?!=)", " not ", re.sub(r"(?<=\d)[uUlL]+\b", "", text).replace("&&", " and ").replace("||", " or ")).strip()
    try:
        root = ast.parse(text, mode="eval").body
    except SyntaxError:
        return None

    def walk(node: ast.AST) -> bool | None:
        if isinstance(node, ast.BoolOp):
            vals = [walk(v) for v in node.values]
            if isinstance(node.op, ast.And):
                return False if False in vals else (True if all(v is True for v in vals) else None)
            return True if True in vals else (False if all(v is False for v in vals) else None)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return None if (v := walk(node.operand)) is None else not v
        if isinstance(node, ast.Name):
            return False if node.id in _WIN_MACROS else (True if node.id in _MAC_MACROS else (version == _VERSION_INDEX[node.id] if node.id in _VERSION_INDEX else None))
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and (fn := _AST_OPS.get(type(node.ops[0]))):
            l, r = node.left, node.comparators[0]
            if isinstance(l, ast.Name) and l.id == "BUILD_VERSION" and isinstance(r, ast.Constant) and isinstance(r.value, int):
                return fn(version, r.value)
            if isinstance(r, ast.Name) and r.id == "BUILD_VERSION" and isinstance(l, ast.Constant) and isinstance(l.value, int):
                return fn(l.value, version)
        return None

    return walk(root)


def _is_guarded_for(guards: tuple[str, ...], mac_build: str) -> bool:
    versions = (4,) if "CI" in mac_build else (0, 1)
    return any(all(_eval_pp(expr, v) is False for v in versions) for expr in guards)


def _guards_by_line(whole: str) -> tuple[list[tuple[str, ...]], set[int]]:
    lines = whole.split("\n")
    guards: list[tuple[str, ...]] = [()] * (len(lines) + 1)
    breaks, stack = set(), []
    for num, raw in enumerate(lines, 1):
        guards[num] = tuple(active for active, _ in stack)
        if not (m := _PP.match(raw)):
            continue
        kw, rest = m[1], re.sub(r"//[^\n]*|/\*.*?\*/", " ", m[2], flags=re.DOTALL).strip()
        if kw in ("ifdef", "ifndef"):
            head = rest.split()[0] if rest.split() else ""
            cond = ("" if kw == "ifdef" else "!") + f"defined({head})" if head else ""
            stack.append((cond, [cond]))
        elif kw == "if":
            stack.append((rest, [rest]))
        elif kw in ("elif", "else") and stack:
            breaks.add(num)
            _, prev = stack[-1]
            prior = " || ".join(f"({p})" for p in prev if p)
            active = f"!({prior}) && ({rest})" if (kw == "elif" and prior) else (rest if kw == "elif" else (f"!({prior})" if prior else ""))
            stack[-1] = (active, [*prev, rest] if kw == "elif" else prev)
        elif kw == "endif" and stack:
            breaks.add(num)
            stack.pop()
    return guards, breaks


def _blank_pp_lines(code: str, keep_defines: bool = False) -> str:
    return "\n".join(
        ln if not ln.lstrip().startswith("#") else (
            " " * len(m[1]) + ln[len(m[1]) :]
            if keep_defines and (m := re.match(r"^([ \t]*#[ \t]*define[ \t]+[A-Za-z_]\w*(?:\([^)]*\))?)", ln))
            else " " * len(ln)
        )
        for ln in code.split("\n")
    )


def _brace_spans(code_no_pp: str) -> list[tuple[int, int, str | None]]:
    spans, stack, stmt_start = [], [], 0
    for m in re.finditer(r"[{};:]", code_no_pp):
        ch, pos = m[0], m.start()
        if ch == "{":
            head = _DECLSPEC.sub(" ", code_no_pp[stmt_start:pos])
            cls = None
            if "(" not in head and "=" not in head:
                cm = re.search(r"\b(?:class|struct|union)\s+([A-Za-z_]\w*)\b", head)
                cls = cm[1] if cm else ("<anon>" if re.search(r"\b(?:class|struct|union)\s*$", head) else None)
            stack.append((pos, cls))
        elif ch == "}" and stack:
            open_off, cls = stack.pop()
            spans.append((open_off, pos, cls))
        if ch in "{};" or (ch == ":" and re.search(r"\b(?:public|private|protected)\s*$", code_no_pp[stmt_start:pos])):
            stmt_start = pos + 1
    return spans


def _parse_head(head: str) -> tuple[bool, str | None]:
    clean = re.sub(r"^\s*(?:(?:public|private|protected)\s*:\s*)+", "", _DECLSPEC.sub(" ", head))
    if clean.lstrip().startswith("template") and (lt := clean.find("<")) >= 0:
        depth = 0
        for idx in range(lt, len(clean)):
            depth += (clean[idx] == "<") - (clean[idx] == ">")
            if depth == 0:
                clean = clean[idx + 1 :]
                break
    if _NON_FUNC.match(clean) or (lp := clean.find("(")) < 0:
        return False, None
    if re.search(r"\boperator\s*$", clean[:lp]) and (op_call := re.match(r"\(\s*\)\s*\(", clean[lp:])):
        lp += op_call.end() - 1
    before_lp, eq = clean[:lp], re.search(r"(?<![=!<>+\-*/&|^%])=(?!=)", clean)
    if (eq and eq.start() < lp and "operator" not in before_lp) or re.match(r"\s*(?:[A-Za-z_]\w*\s*::\s*)?\*", clean[lp + 1 :]):
        return False, None
    if not (m := _FN_NAME.search(before_lp)):
        return False, None
    name = re.sub(r"\s+", " ", m[0].strip())
    if name.startswith("operator ") and (tail := name[9:].strip()) and not tail[0].isalpha():
        return True, "operator" + tail.replace(" ", "")
    return True, ("~" + name[1:].strip() if name.startswith("~") else name)


def _pair_decl(
    whole: str, code_no_pp: str, end: int, line: int,
    breaks: set[int], spans: list[tuple[int, int, str | None]], is_header: bool,
) -> _DeclInfo | None:
    if not (m := _NON_SPACE.search(code_no_pp, end)) or m[0] == "}":
        return None
    start, dline = m.start(), line_of(whole, m.start())
    if any(line < br < dline for br in breaks):
        return None
    paren = bracket = 0
    dpos, delim = -1, ""
    for idx in range(start, len(code_no_pp)):
        ch = code_no_pp[idx]
        paren += (ch == "(") - (ch == ")" and paren > 0)
        bracket += (ch == "[") - (ch == "]" and bracket > 0)
        if paren == 0 and bracket == 0 and ch in ";{}":
            dpos, delim = idx, ch
            break
    if delim not in (";", "{"):
        return None
    head = code_no_pp[start:dpos]
    is_func, fn_name = _parse_head(head)
    match_span = next((s for s in spans if s[0] == dpos), None) if delim == "{" else None
    decl_end = (match_span[1] + 1) if match_span else (dpos + 1)
    inner = [s for s in spans if s[0] < start < s[1]]
    enclosing = min(inner, key=lambda s: s[1] - s[0])[2] if inner else None
    is_inline = bool(_INLINE_KW.search(head)) or (delim == "{" and is_func and (enclosing is not None or is_header))
    return _DeclInfo(start, decl_end, dline, is_func, is_inline, delim == ";" and is_func and bool(re.search(r"=\s*0\s*$", head)), fn_name, enclosing)


def _scan_annotations(text: str, path: str) -> tuple[str, list[_Annotation]]:
    whole = joined(text)
    bare = blanked(whole)
    code_no_pp = _blank_pp_lines(bare)
    guards, breaks = _guards_by_line(whole)
    spans = _brace_spans(code_no_pp)
    is_header = PurePosixPath(path.replace("\\", "/")).suffix.lower() in HEADERS
    anns = []
    for offset, comment in comments(whole):
        slots = _SLOT.findall(comment) if comment.startswith("//") else []
        mac_slots = tuple((b, v) for b, v in slots if b.startswith("BW1M"))
        if not mac_slots:
            continue
        line = line_of(whole, offset)
        decl = _pair_decl(whole, code_no_pp, offset + len(comment), line, breaks, spans, is_header)
        anns.append(_Annotation(line, tuple((b, v) for b, v in slots if b.startswith("BW1W")), mac_slots, guards[line], decl))
    return _blank_pp_lines(bare, keep_defines=True), anns


def _check_null_rules(ann: _Annotation, path: str) -> list[Finding]:
    null_macs = [b for b, v in ann.mac_slots if v == "null"]
    if not null_macs or is_windows_only_path(path):
        return []
    win_inlined = any(v == "inlined" for _, v in ann.win_slots)
    win_pure = any(v == "purecall" for _, v in ann.win_slots)
    is_inline, is_pure = bool(ann.decl and ann.decl.is_inline), bool(ann.decl and ann.decl.is_pure_virtual)
    out = []
    for mb in null_macs:
        if _is_guarded_for(ann.guards, mb) or (is_pure and win_pure and not is_inline and not win_inlined):
            continue
        if win_inlined or is_inline:
            target = (ann.decl.fn_name if ann.decl and ann.decl.fn_name else "inline declaration")
            out.append(Finding("inline_marked_null", ann.line, f"{mb} null on {target}: use `inlined` or a Mac address"))
        else:
            out.append(Finding("unjustified_null", ann.line, f"{mb} null without a Windows-only or post-Mac guard"))
    return out


def lint_bw1_mac_null(text: str, path: str = "work.cpp") -> tuple[Finding, ...]:
    """Single-file BW1 Mac `null` gate (Rules 1 and 3)."""
    found = [f for ann in _scan_annotations(text, path)[1] for f in _check_null_rules(ann, path)]
    return tuple(dict.fromkeys(sorted(found, key=lambda one: (one.line, one.rule, one.text))))


def _mask_decl_heads(code: str, name: str) -> str:
    if not re.fullmatch(r"[A-Za-z_]\w*", name):
        return code
    pat = re.compile(rf"(?P<lead>^|[;{{}}:])(?P<pre>[ \t]*[^;{{}}()=]*?)\b(?:[A-Za-z_]\w*\s*::\s*)?{re.escape(name)}\s*\([^;{{}}]*\)(?:\s*const)?(?:\s*:\s*[^{{;]+)?(?=\s*[{{;])", re.MULTILINE)

    def repl(m: re.Match[str]) -> str:
        pre = m.group("pre").strip()
        first = re.match(r"[A-Za-z_]\w*", pre)
        if not pre or pre.endswith((".", "->", "::", "!", "~", "+", "-", "/", "%", "|", "^", "?", ",")) or not first or first[0] in _CALL_PREFIX_BAD:
            return m[0]
        return m.group("lead") + re.sub(r"[^\n]", " ", m[0][len(m.group("lead")) :])

    return pat.sub(repl, code)


def _has_call_or_ref(name: str, enclosing: str | None, corpus: list[str]) -> bool:
    if name.startswith("operator"):
        op = name[8:].strip()
        pat = re.compile(rf"\boperator\s*{re.escape(op)}|{re.escape(op)}" if op and not op[0].isalpha() else rf"\boperator\s+{re.escape(op)}\b")
    elif name.startswith("~"):
        cls = re.escape(name[1:].strip())
        pat = re.compile(rf"~\s*{cls}\b|\bdelete\b|\b{cls}\b")
    elif enclosing and name == enclosing:
        esc = re.escape(name)
        pat = re.compile(rf"\b{esc}\s*(?:\(|[A-Za-z_])|\bnew\b[^{{;]*\b{esc}\b")
    else:
        esc = re.escape(name)
        pat = re.compile(rf"\b{esc}\s*(?:<[^;{{}}()]*>)?\s*\(|(?:&|return|=|,|\()\s*(?:[A-Za-z_]\w*\s*::\s*)*{esc}\b")
    return any(pat.search(buf) for buf in corpus)


def check_wave_mac_annotations(
    changed_files: Mapping[str, str], added_lines_by_file: Mapping[str, set[int]] | None = None,
) -> dict[str, tuple[Finding, ...]]:
    """Multi-file BW1 Mac annotation gate (Rules 1, 2, and 3) across a wave's changed files."""
    scanned = {p: _scan_annotations(text, p) for p, text in changed_files.items()}
    results: dict[str, list[Finding]] = {p: [] for p in changed_files}
    for path, (_, anns) in scanned.items():
        added = None if added_lines_by_file is None else added_lines_by_file.get(path)
        for ann in anns:
            dline = ann.decl.line if ann.decl else None
            if added is not None and ann.line not in added and (dline is None or dline not in added):
                continue
            results[path].extend(_check_null_rules(ann, path))
            inlined_macs = [b for b, v in ann.mac_slots if v == "inlined"]
            if not (inlined_macs and ann.decl and ann.decl.is_func and ann.decl.fn_name):
                continue
            corpus = [
                _mask_decl_heads(
                    buf[: ann.decl.start] + re.sub(r"[^\n]", " ", buf[ann.decl.start : ann.decl.end]) + buf[ann.decl.end :] if other == path else buf,
                    ann.decl.fn_name,
                )
                for other, (buf, _) in scanned.items()
            ]
            if not _has_call_or_ref(ann.decl.fn_name, ann.decl.enclosing_class, corpus):
                results[path].extend(Finding("inlined_without_use", ann.line, f"{mb} inlined on {ann.decl.fn_name} has no call or reference site in the wave") for mb in inlined_macs)
    return {p: tuple(dict.fromkeys(sorted(fs, key=lambda one: (one.line, one.rule, one.text)))) for p, fs in results.items()}
