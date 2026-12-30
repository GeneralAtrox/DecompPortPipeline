"""Token-only proposals for implementation locals. Every proposal still needs object verification."""
from __future__ import annotations

import re
from collections.abc import Iterator

from core.headers.members import KEYWORDS
from core.wave.lint_gate import check_source_lint
from matching.cxx_source import BUILTIN, Edit, SourceError
from matching.cxx_types import TypedFunction
from modes.mode_a.lint_code import identifiers

PLACEHOLDER = re.compile(r"\b(?:[a-z]Var\d+|local_\w+|[av]\d+|arg_?\d+|param_\d+|result)\b")
_RESERVED = KEYWORDS | BUILTIN | set("""
alignof and and_eq asm bitand bitor break case catch char8_t char16_t char32_t compl concept
consteval constexpr constinit const_cast continue co_await co_return co_yield decltype default
do dynamic_cast export goto module import noexcept not not_eq nullptr or or_eq reinterpret_cast
requires static_assert static_cast switch thread_local try typeid xor xor_eq restrict typeof
typeof_unqual final override true false
""".split())
_UNSAFE = set("""
static extern typedef register thread_local _Thread_local __thread constexpr constinit
alignas _Alignas __attribute __attribute__ __declspec __asm __asm__ _asm asm
using try catch __try __except __finally namespace decltype typeof __typeof __typeof__ typeof_unqual
""".split())
_EXPRESSIONS = {
    "return", "sizeof", "delete", "throw", "case", "if", "while", "switch",
    "co_return", "co_yield", "co_await",
}


def _safe(name: str) -> bool:
    return bool(
        re.fullmatch(r"[a-z][a-z0-9_]*", name)
        and name not in _RESERVED
        and not name.startswith(("arg", "local_", "unk", "pad", "gap"))
        and not PLACEHOLDER.fullmatch(name)
        and not check_source_lint(name)
        and not any(identifiers(name))
    )


def _fresh(stem: str, taken: set[str]) -> str:
    if not _safe(stem):
        stem = "val"
    if stem not in taken:
        return stem
    for index in range(2, len(taken) + 3):
        name = f"{stem}_{index}"
        if name not in taken and _safe(name):
            return name
    return _fresh("val", taken)


def _rhs(fn: TypedFunction, at: int) -> str:
    while fn.word(at) == "(" and fn.is_cast(at):
        at = fn.close[at] + 1
    while fn.word(at + 1) in (".", "->", "::"):
        at += 2
    word = fn.word(at)
    stem = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", word).lower()
    if fn.word(at + 1) == "(":
        if stem.startswith("sl_"):
            return stem[3:] + "_val"
        return re.sub(r"^(get|find|read|fetch|load|compute|calc)_", "", stem)
    if fn.word(at + 1) == "[":
        if stem.endswith("ies"):
            return stem[:-3] + "y"
        return stem[:-1] if stem.endswith("s") and not stem.endswith("ss") else "elem"
    if fn.word(at - 1) in (".", "->"):
        return stem
    return ""


def _catch_headers(fn: TypedFunction):
    # The statement reader does not give exception handlers their own node.
    for i in range(fn.body_at, fn.end_at):
        if fn.word(i) == "catch" and fn.word(i + 1) == "(":
            yield i + 2, fn.close[i + 1]


def _declarations(fn: TypedFunction):
    """An unknown scope end marks a declaration used only to detect shadowing."""
    for lo, hi in fn.split(fn.params_at + 1, fn.close[fn.params_at], ","):
        yield lo, hi, fn.end_at, fn._declarators(lo, hi)
    for lo, hi in _catch_headers(fn):
        yield lo, hi, None, fn._declarators(lo, hi)
    ends = {kid.lo: block.hi for block in fn.blocks() for kid in block.kids}
    for stmt in fn.statements():
        if stmt.kind == "decl":
            yield stmt.lo, stmt.hi - 1, ends.get(stmt.lo), fn.declared(stmt)
        elif stmt.kind in ("for", "if", "while", "switch"):
            for index, (lo, hi) in enumerate(fn.split(*stmt.cond, ";")[:2]):
                end = stmt.hi if stmt.kind == "for" and index == 0 else None
                yield lo, hi, end, fn._declarators(lo, hi)


def _alternatives(fn: TypedFunction, first: int, second: int, uses: list[int]) -> bool:
    """Only pair direct arms of one conditional, never two independent #ifs."""
    a, b = fn.toks[first].start, fn.toks[second].start
    conditions = [(d.start, m[1]) for d in fn.directives
                  if (m := re.match(r"#\s*(if|ifdef|ifndef|elif|else|endif)\b", d.text))]
    return any(
        start < a < middle < b < stop and op in ("if", "ifdef", "ifndef")
        and arm == "else" and close == "endif"
        and not any(middle < fn.toks[i].start < b for i in uses)
        for (start, op), (middle, arm), (stop, close)
        in zip(conditions, conditions[1:], conditions[2:])
    )


def _safe_declaration(
    fn: TypedFunction, lo: int, hi: int, at: int, kind: str, directives: set[str],
) -> bool:
    words = {t.text for t in fn.toks[lo:hi]}
    if words & _UNSAFE or "[[" in fn.span(lo, hi):
        return False
    if any(fn.toks[lo].start < d.start < fn.toks[hi - 1].end for d in fn.directives):
        return False
    # A direct initializer can also be a block-scope function prototype.
    if fn.word(at + 1) == "(":
        return False
    prefix = {t.text for t in fn.toks[lo:at]}
    if prefix & directives or any(w.isupper() and len(w) > 1 for w in prefix):
        return False
    # Storage macros from headers can look like an extra type specifier.
    parts = kind.rstrip("*&").split()
    return bool(prefix & {"struct", "enum", "class", "::"}) or len(parts) <= 1 or all(
        word in BUILTIN for word in parts
    )


def _skip_angles(fn: TypedFunction, at: int, end: int) -> int | None:
    """Return token index after a balanced '<...>' template argument list, or None."""
    depth = 0
    while at < end:
        word = fn.word(at)
        if word == "<":
            depth += 1
            at += 1
        elif word in (">", ">>"):
            depth -= len(word)
            if depth <= 0:
                return at + 1 if depth == 0 else None
            at += 1
        elif word in (";", "{", "}"):
            return None
        else:
            at = fn.step(at)
    return None


def _closes_template(fn: TypedFunction, at: int) -> bool:
    """True when '>' or '>>' closes a balanced '<...>' after an identifier."""
    depth, pos = 0, at
    openers = {end: start for start, end in fn.close.items()}
    while pos > fn.params_at:
        word = fn.word(pos)
        if word in (">", ">>"):
            depth += len(word)
            pos -= 1
        elif word == "<":
            depth -= 1
            if depth == 0:
                return pos > fn.params_at and fn.toks[pos - 1].kind == "name"
            if depth < 0:
                return False
            pos -= 1
        elif word in (")", "]"):
            opener = openers.get(pos)
            if opener is None or opener <= fn.params_at:
                return False
            pos = opener - 1
        elif word in (";", "{", "}", "(", "["):
            return False
        else:
            pos -= 1
    return False


def _has_nested_block(fn: TypedFunction, lo: int, hi: int) -> bool:
    """True when a non-block statement embeds a compound block (lambda, statement-expr, etc.)."""
    for k in range(lo, hi):
        if fn.word(k) == "{" and k in fn.close:
            end = fn.close[k]
            if any(fn.word(j) == ";" for j in range(k + 1, end)) or fn.word(k - 1) in (
                ")", "]", "mutable", "noexcept",
            ):
                return True
    return False


def _local_types(fn: TypedFunction) -> set[str]:
    """Type names visibly declared in this translation unit before the end of the function."""
    names: set[str] = set()
    limit = fn.end_at
    i = 0
    while i < limit:
        word = fn.word(i)
        if word in ("struct", "class", "union", "enum") and i + 1 < limit and fn.toks[i + 1].kind == "name":
            names.add(fn.word(i + 1))
        elif word == "typedef":
            j = i + 1
            while j < limit and fn.word(j) != ";":
                nxt = fn.step(j)
                if fn.word(nxt) in (";", ",", "[") and fn.toks[j].kind == "name":
                    names.add(fn.word(j))
                elif fn.word(j) == "(" and j in fn.close and fn.word(fn.close[j] + 1) in ("(", "[", ";", ","):
                    inner = fn.close[j] - 1
                    if inner > j and fn.toks[inner].kind == "name":
                        names.add(fn.word(inner))
                j = nxt
            i = j
        i += 1
    return names - BUILTIN - _UNSAFE


def _declaration_start(fn: TypedFunction, start: int, end: int) -> bool:
    at = start
    if fn.word(at) == "::":
        at += 1
    if at >= end or fn.word(at) in _EXPRESSIONS or fn.toks[at].kind != "name":
        return False
    word = fn.word(at)
    if word in BUILTIN or word in ("auto", "typename"):
        return True
    while at < end:
        at += 1
        if at < end and fn.word(at) == "<":
            at = _skip_angles(fn, at, end) or end + 1
            if at > end:
                return False
        if at < end and fn.word(at) == "::":
            at += 1
            if at >= end or fn.toks[at].kind != "name":
                return False
            continue
        break
    if at >= end:
        return False
    after = fn.word(at)
    if fn.toks[at].kind == "name" or after in ("*", "&", "&&"):
        return True
    if after == "(" and at in fn.close:
        after_paren = fn.step(at)
        return (
            fn.word(at + 1) in ("*", "&", "&&", "::")
            or fn.word(after_paren) in ("(", "[", "=", "{", ",")
            or any(fn.word(k) == "::" for k in range(at + 1, fn.close[at]))
        )
    return False


def _blocked(fn: TypedFunction) -> set[int]:
    """Mark unsafe statements and declarator separators, even when parsed as expressions."""
    blocked = {end for start, end in fn.close.items() if fn.word(start) == "("
               and fn.word(start - 1) in ("__attribute", "__attribute__", "__declspec")}
    for i in range(fn.body_at, fn.end_at):
        if fn.word(i) == "using":
            ends = [end for start, end in fn.close.items()
                    if fn.word(start) == "{" and start < i < end]
            blocked.update(range(i, min(ends) if ends else fn.end_at))
    spans = [(stmt.kind, *(stmt.cond or (stmt.lo, stmt.hi)))
             for stmt in fn.statements() if stmt.kind != "block"]
    spans.extend(("catch", lo, hi) for lo, hi in _catch_headers(fn))
    for kind, lo, hi in spans:
        words = {t.text for t in fn.toks[lo:hi]}
        if (words & _UNSAFE or "[[" in fn.span(lo, hi)
                or ("auto" in words and "[" in words)
                or ("{" in words and (words & {"struct", "union", "enum"} or _has_nested_block(fn, lo, hi)))):
            blocked.update(range(lo, hi))
        elif "," in words:
            clauses = fn.split(lo, hi, ";")
            if kind == "for":
                clauses = clauses[:2]
            for start, end in clauses:
                if start < end and _declaration_start(fn, start, end):
                    blocked.update(a - 1 for a, _ in fn.split(start, end, ",")[1:])
    return blocked


def _ambiguous(fn: TypedFunction, i: int, blocked: set[int], local_types: set[str]) -> bool:
    if i in blocked or fn.word(i + 1) in ("::", ":"):
        return True
    # The reader may have missed a declaration such as C89's implicit-int 'static *v1'.
    prev = i - 1
    while fn.word(prev) in ("*", "&", "&&", "(", "const", "volatile",
                            "restrict", "__restrict", "__restrict__"):
        prev -= 1
    prev_word = fn.word(prev)
    if prev_word in ("}", "::", "]", "..."):
        return True
    if prev_word in (")", ",") and prev in blocked:
        return True
    if prev_word in (">", ">>") and _closes_template(fn, prev):
        return True
    if fn.toks[prev].kind != "name" or prev_word in _EXPRESSIONS:
        return False
    # Keep call arguments and conditions such as use(v1) and if (v1), while refusing
    # parenthesized declarators such as T (*v1) = 0, T (v1) = 0, T (*v1), *a, and ext_int (*v1);.
    if fn.word(prev + 1) == "(" and prev_word not in BUILTIN and prev_word not in _UNSAFE:
        after = fn.step(prev + 1)
        return (
            prev_word in local_types
            or fn.word(prev - 1) in BUILTIN
            or (fn.word(prev - 1) == "::" and fn.word(prev - 2) in ("{", ";", "}", ")", ":", "else"))
            or after in blocked
            or fn.word(after) in ("(", "[", "=")
            or (fn.word(after) == "{" and after != fn.body_at)
            or (fn.word(prev + 2) in ("*", "&", "&&", "(") and fn.word(after) in (";", ",", "=", "(", "[", "{"))
        )
    return True


def _initializers(fn: TypedFunction) -> tuple[TypedFunction, set[int]]:
    """Skip constructor targets, but still visit arguments inside each initializer."""
    targets = set()
    i = fn.close[fn.params_at] + 1
    if fn.word(i) != ":":
        return fn, targets
    while fn.word(i) not in (";", ""):
        if fn.word(i) == "{" and fn.toks[i - 1].kind != "name" and fn.word(i - 1) not in (">", ">>"):
            break
        if fn.word(i - 1) in (":", ",") and fn.word(i + 1) in ("(", "{"):
            targets.add(i)
        i = fn.step(i)
    if i != fn.body_at and fn.word(i) == "{":
        # The reader takes the first brace as the body, even in 'member{arg}'.
        # Keep its cached statements untouched for other rewrites.
        fn = TypedFunction(fn.text, "::".join((*fn.scope, fn.name)))
        fn.body_at, fn.end_at = i, fn.close[i] + 1
    return fn, targets


def rename_placeholder_locals(fn: TypedFunction) -> Iterator[tuple[str, list[Edit]]]:
    """Rename one unambiguous binding at a time, leaving qualified names and prototypes alone."""
    directives = {word for d in fn.directives for word in re.findall(r"\w+", d.text)}
    taken = {t.text for t in fn.toks} | set(fn.own_members) | directives
    candidates = {}
    fn, targets = _initializers(fn)
    try:
        for lo, hi, end, declarations in _declarations(fn):
            for name, kind, value in declarations:
                if PLACEHOLDER.fullmatch(name):
                    candidates.setdefault(name, []).append((lo, hi, end, kind, value))
    except SourceError:
        return

    blocked, local_types = _blocked(fn), _local_types(fn)
    for name, bindings in candidates.items():
        lo, hi, end, kind, value = bindings[0]
        if end is None or name in directives or name in fn.own_members:
            continue
        uses = [i for i in fn.uses(name, fn.params_at + 1, fn.end_at) if i not in targets]
        if not uses or not lo <= uses[0] < hi or uses[-1] >= end:
            continue
        if len(bindings) > 1 and not (
            len(bindings) == 2 and lo > fn.body_at and bindings[1][2] == end
            and _alternatives(fn, lo, bindings[1][0], uses)
        ):
            continue
        declared = set()
        for start, stop, _, type_name, _ in bindings:
            at = next((i for i in uses if start <= i < stop), None)
            if at is not None and _safe_declaration(fn, start, stop, at, type_name, directives):
                declared.add(at)
        if len(declared) != len(bindings) or any(
            _ambiguous(fn, i, blocked, local_types) for i in uses if i not in declared
        ):
            continue
        if any(fn.word(i - 2) == "for" and fn.word(i - 1) == "(" for i in uses) or (
            fn.word(lo - 2) == "for" and fn.word(lo - 1) == "("
        ):
            stem = "idx"
        else:
            start, stop = value
            if start == stop:
                start = next((i + 2 for i in uses if fn.word(i + 1) == "="), None)
            stem = _rhs(fn, start) if start is not None else ""
            stem = stem or ("ptr" if "*" in kind else "input" if lo < fn.body_at else "val")
        fresh = _fresh(stem, taken)
        taken.add(fresh)
        yield "rename_local", [fn.edit(i, i + 1, fresh) for i in uses]
