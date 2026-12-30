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
""".split())
_EXPRESSIONS = {"return", "sizeof", "delete", "throw", "case", "co_return", "co_yield", "co_await"}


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


def _declarations(fn: TypedFunction):
    """An unknown scope end marks a declaration used only to detect shadowing."""
    for lo, hi in fn.split(fn.params_at + 1, fn.close[fn.params_at], ","):
        yield lo, hi, fn.end_at, fn._declarators(lo, hi)
    # The statement reader does not give exception handlers their own node.
    for i in range(fn.body_at, fn.end_at):
        if fn.word(i) == "catch" and fn.word(i + 1) == "(":
            lo, hi = i + 2, fn.close[i + 1]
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


def _ambiguous(fn: TypedFunction, i: int) -> bool:
    if fn.word(i + 1) in ("::", ":"):
        return True
    # The reader may have missed a declaration such as C89's implicit-int 'static *v1'.
    prev = i - 1
    while fn.word(prev) in ("*", "&", "const", "volatile"):
        prev -= 1
    return fn.toks[prev].kind == "name" and fn.word(prev) not in _EXPRESSIONS


def _initializers(fn: TypedFunction) -> tuple[TypedFunction, set[int]]:
    """Skip constructor targets, but still visit arguments inside each initializer."""
    targets = set()
    i = fn.close[fn.params_at] + 1
    if fn.word(i) != ":":
        return fn, targets
    while fn.word(i) not in ("{", ";", ""):
        if fn.word(i - 1) in (":", ",") and fn.word(i + 1) in ("(", "{"):
            targets.add(i)
            i += 1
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
        if len(declared) != len(bindings) or any(_ambiguous(fn, i) for i in uses if i not in declared):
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
