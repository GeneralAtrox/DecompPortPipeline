"""Cross-TU shared-header constant duplication, mid-file `#include`, and helper-header lint.

Constants or `.CRT$XCU` initializers that recur across translation units belong in a shared header
included in original include order, never copy-pasted or renamed into `.cpp` files.
"""
from __future__ import annotations

import ast
import math
import operator
import re
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

from modes.mode_a.lint_scope import file_scope
from modes.mode_a.lint_text import Finding, blanked, joined, line_of

_SOURCES = frozenset({".c", ".cc", ".cpp", ".cxx"})
_HEADERS = frozenset({".h", ".hh", ".hpp", ".hxx", ".inl"})
_TABLE_EXTS = frozenset({".inc", ".def", ".tbl", ".x", ".inl"})
_INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*(?:"([^"\n]+)"|<([^>\n]+)>)', re.MULTILINE)
_PP_LINE = re.compile(r"^[ \t]*#[ \t]*(\w+)(.*)$")
_INVENTED_HELPER = re.compile(
    r"(?:^|[/\\])[A-Za-z0-9_.-]+(?:Inline|Inlines|Helper|Helpers|Util|Utils|Utility|Utilities)\.(?:h|hh|hpp|hxx|inl)$",
    re.I,
)
_INVENTED_CONSTS = re.compile(
    r"(?:^|[/\\])[A-Za-z0-9_.-]+(?:Const|Consts|Constant|Constants)\.(?:h|hh|hpp|hxx|inl)$", re.I
)
_STORAGE = re.compile(r"\b(?:static|const)\b")
_SKIP_STMT = re.compile(
    r"^\s*(?:extern\b(?!\s*\")|typedef\b|using\b|template\b|friend\b|class\b|struct\b|union\b|enum\b|namespace\b)"
)
_ASSIGN_DECL = re.compile(
    r"^\s*(?P<head>(?:[\w:*&<>,\s])+?)\b(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]\n]*\])?\s*=\s*(?P<init>.+)$", re.S
)
_CTOR_DECL = re.compile(
    r"^\s*(?P<head>(?:[\w:*&<>,\s])+?)\b(?P<name>[A-Za-z_]\w*)\s*\((?P<args>[^;{}]+)\)\s*$", re.S
)
_BRACE_DECL = re.compile(
    r"^\s*(?P<head>(?:[\w:*&<>,\s])+?)\b(?P<name>[A-Za-z_]\w*)\s*\{(?P<args>[^{};]+)\}\s*$", re.S
)
_TYPE_CAST = re.compile(
    r"\(\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?(?:float|double|int|long|short|char|u?int\d+_t)\s*\)"
)
_STATIC_CAST = re.compile(r"\bstatic_cast\s*<[^<>]+>\s*")
_FLOAT_SUFFIX = re.compile(r"(\d(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)[fFlL]\b")
_INT_SUFFIX = re.compile(r"\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]+\b")
_PARAM_ARG = re.compile(
    r"^\s*(?:void\s*$|(?:const\s+|volatile\s+|unsigned\s+|signed\s+|struct\s+|class\s+|enum\s+)*"
    r"[A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*(?:\s*[*&]+\s*|\s+)[A-Za-z_]\w*(?:\s*\[[^\]]*\])?\s*$)"
)
_TRIVIAL_NUMS = frozenset({-2.0, -1.0, -0.5, 0.0, 0.25, 0.5, 1.0, 2.0, 3.0, 4.0, 8.0, 10.0, 16.0})
_BINOPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
    ast.Mod: operator.mod, ast.LShift: operator.lshift, ast.RShift: operator.rshift,
    ast.BitOr: operator.or_, ast.BitAnd: operator.and_, ast.BitXor: operator.xor,
}
_UNOPS = {ast.UAdd: operator.pos, ast.USub: operator.neg, ast.Invert: operator.invert}
_FUNCS = {
    "log": math.log, "logf": math.log, "log10": math.log10, "exp": math.exp, "expf": math.exp,
    "sqrt": math.sqrt, "sqrtf": math.sqrt, "sin": math.sin, "sinf": math.sin, "cos": math.cos,
    "cosf": math.cos, "tan": math.tan, "acos": math.acos, "asin": math.asin, "atan": math.atan,
    "fabs": math.fabs, "fabsf": math.fabs, "abs": abs, "pow": math.pow, "powf": math.pow,
}
_MATH_NAMES = {"M_PI": math.pi, "PI": math.pi, "M_PI_2": math.pi / 2.0, "M_E": math.e}
_INT_OPS = (ast.LShift, ast.RShift, ast.BitOr, ast.BitAnd, ast.BitXor)


@dataclass(frozen=True)
class HeaderConstant:
    header: str
    name: str
    line: int
    type_key: str
    expr_key: str
    num_value: float | None
    ctor_key: tuple[str, str] | None
    nontrivial: bool


def _norm_path(path: str) -> str:
    return PurePosixPath(path.replace("\\", "/")).as_posix().casefold()


def _base_type(head: str) -> str:
    tokens = [t for t in re.findall(r"[A-Za-z_]\w*|::|\*|&", head)
              if t not in {"static", "const", "volatile", "inline", "constexpr", "extern", "struct", "class"}]
    return "".join(tokens)


def _norm_expr(expr: str) -> str:
    cleaned = _STATIC_CAST.sub("", _TYPE_CAST.sub("", expr))
    cleaned = _FLOAT_SUFFIX.sub(r"\1", _INT_SUFFIX.sub(r"\1", cleaned))
    return re.sub(r"\s+", "", cleaned)


def _eval_ast(node: ast.AST) -> float:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return float(node.value)
    if isinstance(node, ast.Name) and node.id in _MATH_NAMES:
        return _MATH_NAMES[node.id]
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNOPS:
        val = _eval_ast(node.operand)
        return float(_UNOPS[type(node.op)](int(val) if isinstance(node.op, ast.Invert) else val))
    if isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
        left, right = _eval_ast(node.left), _eval_ast(node.right)
        if type(node.op) in _INT_OPS:
            return float(_BINOPS[type(node.op)](int(left), int(right)))
        return float(_BINOPS[type(node.op)](left, right))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _FUNCS:
        return float(_FUNCS[node.func.id](*(_eval_ast(a) for a in node.args)))
    raise ValueError("non-constant")


def _eval_num(expr: str) -> float | None:
    cleaned = _FLOAT_SUFFIX.sub(r"\1", _INT_SUFFIX.sub(r"\1", _STATIC_CAST.sub("", _TYPE_CAST.sub("", expr)))).strip()
    if not cleaned or len(cleaned) > 160 or any(ch in cleaned for ch in "{};?\"'"):
        return None
    try:
        val = _eval_ast(ast.parse(cleaned, mode="eval").body)
    except (SyntaxError, ValueError, ZeroDivisionError, OverflowError, TypeError):
        return None
    return val if math.isfinite(val) else None


def _norm_ctor_args(args: str) -> str:
    return ",".join(
        (str(int(n)) if n.is_integer() else f"{n:.6g}") if (n := _eval_num(p)) is not None else _norm_expr(p)
        for p in (raw.strip() for raw in args.split(","))
    )


def _is_proto_args(head: str, args: str) -> bool:
    if re.search(r"\bvoid\b", head) and "*" not in head:
        return True
    parts = [p.strip() for p in args.split(",")]
    return not parts or any(not p or bool(_PARAM_ARG.match(p)) for p in parts)


def _iter_file_statements(code: str) -> Iterator[tuple[int, str]]:
    """Yield `(start_offset, raw_statement_from_code)` for file-scope `;`-terminated statements."""
    outer, start, in_init = file_scope(code), 0, False
    for match in re.finditer(r"[;{}]", outer):
        ch = match[0]
        if ch == "{":
            prefix = code[start : match.start()].rstrip()
            if prefix.endswith("="):
                in_init = True
                continue
            start = match.end()
        elif ch == "}":
            if in_init:
                in_init = False
                continue
            start = match.end()
        else:
            in_init = False
            raw = code[start : match.start()]
            # Advance past leading preprocessor directives so line numbers point to the declaration itself.
            pos = start
            for line in raw.splitlines(keepends=True):
                if not line.strip() or line.lstrip().startswith("#"):
                    pos += len(line)
                else:
                    break
            stmt = code[pos : match.start()]
            if stmt.strip():
                yield pos + len(stmt) - len(stmt.lstrip()), stmt.strip()
            start = match.end()


def extract_file_constants(text: str, path: str) -> tuple[HeaderConstant, ...]:
    """Extract file-scope `static`/`const` variable definitions from a header or source text."""
    code = blanked(joined(text))
    found: list[HeaderConstant] = []
    for offset, stmt in _iter_file_statements(code):
        stmt = re.sub(r"(?m)^[ \t]*#[^\n]*$", "", stmt).strip()
        if not stmt or not _STORAGE.search(stmt) or _SKIP_STMT.match(stmt) or "::" in stmt.split("=", 1)[0].split("(", 1)[0]:
            continue
        match, kind = _ASSIGN_DECL.match(stmt), "assign"
        if not match:
            if (match := _CTOR_DECL.match(stmt)) and _is_proto_args(match["head"], match["args"]):
                continue
            kind = "ctor" if match else "brace"
            match = match or _BRACE_DECL.match(stmt)
        if not match or not _STORAGE.search(match["head"]) or re.search(r"\bextern\b", match["head"]):
            continue
        if not (type_key := _base_type(match["head"])):
            continue
        ctor_key: tuple[str, str] | None = None
        if kind == "assign":
            init = match["init"].strip()
            if wrapped := re.fullmatch(r"\{([^{}]+)\}", init) or re.fullmatch(rf"{re.escape(type_key)}\s*\(([^()]+)\)", init):
                ctor_key = (type_key, _norm_ctor_args(wrapped[1]))
            expr_key, num_val = _norm_expr(init), None if ctor_key else _eval_num(init)
        else:
            if not (args := match["args"].strip()):
                continue
            ctor_key = (type_key, _norm_ctor_args(args))
            expr_key, num_val = f"{type_key}({ctor_key[1]})", None
        nontrivial = bool(
            ctor_key is not None or (num_val is not None and num_val not in _TRIVIAL_NUMS)
            or (num_val is None and len(expr_key) >= 4 and expr_key not in {"true", "false", "NULL", "nullptr"})
        )
        found.append(HeaderConstant(path, match["name"], line_of(code, offset), type_key, expr_key, num_val, ctor_key, nontrivial))
    return tuple(found)


class HeaderConstantIndex:
    """Indexed shared-header constants and known header paths for cross-TU lint checks."""

    def __init__(self, constants: Iterable[HeaderConstant], known_headers: Collection[str] = ()) -> None:
        self.constants = tuple(constants)
        self.known_headers = frozenset(_norm_path(p) for p in known_headers)
        self.known_basenames = frozenset(PurePosixPath(p).name for p in self.known_headers)
        self._by_name: dict[str, list[HeaderConstant]] = {}
        self._by_ctor: dict[tuple[str, str], list[HeaderConstant]] = {}
        self._by_expr: dict[str, list[HeaderConstant]] = {}
        self._nums: list[HeaderConstant] = []
        self._headers_with_consts: set[str] = set()
        self._basenames_with_consts: set[str] = set()
        for one in self.constants:
            norm = _norm_path(one.header)
            self._headers_with_consts.add(norm)
            self._basenames_with_consts.add(PurePosixPath(norm).name)
            self._by_name.setdefault(one.name, []).append(one)
            if one.nontrivial:
                if one.ctor_key is not None:
                    self._by_ctor.setdefault(one.ctor_key, []).append(one)
                if one.expr_key:
                    self._by_expr.setdefault(one.expr_key, []).append(one)
                if one.num_value is not None:
                    self._nums.append(one)

    def is_known_header(self, inc: str) -> bool:
        return _matches_path(inc, self.known_headers, self.known_basenames)

    def has_constants_in(self, inc: str) -> bool:
        return _matches_path(inc, self._headers_with_consts, self._basenames_with_consts)

    def match(self, item: HeaderConstant) -> HeaderConstant | None:
        """Return an existing shared-header constant duplicated by `item`, even if renamed."""
        if hit := next((e for e in self._by_name.get(item.name, ()) if _same_value(item, e)), None):
            return hit
        if not item.nontrivial:
            return None
        if item.ctor_key is not None and (hits := self._by_ctor.get(item.ctor_key)):
            return hits[0]
        if item.expr_key and (hits := self._by_expr.get(item.expr_key)):
            return hits[0]
        return next((e for e in self._nums if _close(item.num_value, e.num_value)), None)


def _matches_path(inc: str, paths: Collection[str], names: Collection[str]) -> bool:
    norm = _norm_path(inc)
    return norm in paths or PurePosixPath(norm).name in names or any(h.endswith("/" + norm) for h in paths)


def _close(a: float | None, b: float | None) -> bool:
    return a is not None and b is not None and math.isclose(a, b, rel_tol=1e-5, abs_tol=1e-7)


def _same_value(a: HeaderConstant, b: HeaderConstant) -> bool:
    return bool((a.ctor_key is not None and a.ctor_key == b.ctor_key) or (a.expr_key and a.expr_key == b.expr_key) or _close(a.num_value, b.num_value))


def index_header_constants(
    headers: Iterable[tuple[str, str]], known_headers: Collection[str] | None = None
) -> HeaderConstantIndex:
    consts: list[HeaderConstant] = []
    explicit_known = known_headers is not None
    seen_paths = set(known_headers) if explicit_known else set()
    known_norm = frozenset(_norm_path(p) for p in seen_paths)
    for path, text in headers:
        norm = _norm_path(path)
        if explicit_known and norm not in known_norm and norm.removeprefix("src/") not in known_norm:
            continue
        if not explicit_known:
            seen_paths.add(path)
        if PurePosixPath(path.replace("\\", "/")).suffix.lower() in _HEADERS:
            consts.extend(extract_file_constants(text, path))
    return HeaderConstantIndex(consts, seen_paths)


def include_entries(text: str) -> list[tuple[int, str]]:
    """Return `(line_number, included_name)` for active `#include` lines (skipping `#if 0`)."""
    whole = joined(text)
    code = blanked(whole)
    entries: list[tuple[int, str]] = []
    if_stack: list[bool] = []
    for lineno, (raw_line, line) in enumerate(zip(whole.split("\n"), code.split("\n")), 1):
        if m := _PP_LINE.match(line):
            kw, rest = m[1], m[2].strip()
            if kw in ("if", "ifdef", "ifndef"):
                dead = kw == "if" and bool(re.fullmatch(r"0+[uUlL]*", rest))
                if_stack.append(dead)
            elif kw in ("else", "elif") and if_stack:
                if_stack[-1] = False
            elif kw == "endif" and if_stack:
                if_stack.pop()
            elif kw == "include" and not any(if_stack):
                if inc := _INCLUDE.match(raw_line):
                    entries.append((lineno, inc[1] or inc[2]))
    return entries


def mid_file_includes(text: str, path: str = "work.cpp") -> list[Finding]:
    """Flag header `#include` directives placed after file-scope function or data definitions."""
    if PurePosixPath(path.replace("\\", "/")).suffix.lower() not in _SOURCES:
        return []
    whole, code = joined(text), blanked(joined(text))
    outer, first_def = file_scope(code), None
    for match in re.finditer(r"\{", outer):
        before = outer[max(outer.rfind(";", 0, match.start()), outer.rfind("}", 0, match.start())) + 1 : match.start()]
        if not re.search(r"\bnamespace\b|\bextern\s*\"", before) and "(" in before:
            first_def = line_of(code, match.start())
            break
    for offset, stmt in _iter_file_statements(code):
        clean = re.sub(r"(?m)^[ \t]*#[^\n]*$", "", stmt).strip()
        if not clean or _SKIP_STMT.match(clean):
            continue
        ctor = _CTOR_DECL.match(clean)
        if "=" in clean or (ctor and not _is_proto_args(ctor["head"], ctor["args"])):
            ln = line_of(code, offset)
            first_def = ln if first_def is None else min(first_def, ln)
            break
    if first_def is None:
        return []
    return [
        Finding("mid-file-include", ln, f"mid-file #include {inc!r} after definitions (line {first_def}); keep headers at top of file")
        for ln, inc in include_entries(whole)
        if ln > first_def and PurePosixPath(inc.replace("\\", "/")).suffix.lower() not in _TABLE_EXTS
    ]


def is_invented_helper_header(path: str, *, include_constants: bool = True) -> bool:
    norm = path.replace("\\", "/")
    return bool(_INVENTED_HELPER.search(norm) or (include_constants and _INVENTED_CONSTS.search(norm)))


def invented_helper_includes(
    text: str, path: str = "work.cpp", *, known_headers: Collection[str] = (),
    index: HeaderConstantIndex | None = None, before: str = "",
) -> list[Finding]:
    """Flag newly added `#include` of unbacked `*Inline.h` / `*Helpers.h` / `*Utils.h` headers,
    plus duplicate `*Constants.h` headers whenever a known-header manifest/index is present."""
    if PurePosixPath(path.replace("\\", "/")).suffix.lower() not in _SOURCES:
        return []
    old_incs = {_norm_path(inc) for _, inc in include_entries(before)} if before else set()
    known = frozenset(_norm_path(h) for h in known_headers)
    known_names = frozenset(PurePosixPath(h).name for h in known)
    has_manifest = bool(known or (index is not None and index.known_headers))
    return [
        Finding("invented-helper-header", ln, f"#include {inc!r}: invented unbacked helper/inline header; use original project headers")
        for ln, inc in include_entries(text)
        if is_invented_helper_header(inc, include_constants=has_manifest) and _norm_path(inc) not in old_incs
        and not (index is not None and index.is_known_header(inc))
        and not _matches_path(inc, known, known_names)
    ]


def lint_shared_constants(
    text: str, path: str = "work.cpp", index: HeaderConstantIndex | None = None, *,
    before: str = "", known_headers: Collection[str] = (),
) -> list[Finding]:
    """Check a source file for duplicated shared-header constants, removed shared includes,
    mid-file `#include` directives, and invented `*Inline.h`/`*Helpers.h` headers."""
    if PurePosixPath(path.replace("\\", "/")).suffix.lower() not in _SOURCES:
        return []
    found = mid_file_includes(text, path)
    found.extend(invented_helper_includes(text, path, known_headers=known_headers, index=index, before=before))
    if index is None:
        return found
    local_consts = extract_file_constants(text, path)
    for item in local_consts:
        if hit := index.match(item):
            found.append(Finding(
                "shared-header-constant", item.line,
                f"{item.name}: duplicates shared-header constant {hit.name} from {hit.header}; "
                "include the shared header instead of copying into .cpp",
            ))
    if before:
        old_incs = {inc for _, inc in include_entries(before)}
        new_incs = {_norm_path(inc) for _, inc in include_entries(text)}
        old_sigs = {(c.name, c.expr_key) for c in extract_file_constants(before, path)}
        added_consts = [c for c in local_consts if (c.name, c.expr_key) not in old_sigs]
        if added_consts:
            for inc in sorted(old_incs):
                if _norm_path(inc) not in new_incs and index.has_constants_in(inc):
                    found.append(Finding(
                        "removed-shared-include", added_consts[0].line,
                        f"removed shared-constants #include {inc!r} and added local static/const "
                        f"definition(s) ({added_consts[0].name}); restore original #include order",
                    ))
    return found
