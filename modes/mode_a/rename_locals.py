"""Token-only proposals for implementation locals. Every proposal still needs object verification."""
from __future__ import annotations

import re
from collections.abc import Iterator

from core.headers.members import KEYWORDS
from core.wave.lint_gate import check_source_lint
from matching.cxx_source import BUILTIN, Edit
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
alignas _Alignas __attribute __attribute__ __declspec __asm asm
""".split())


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
    """Include excluded declarators when detecting shadowing."""
    for lo, hi in fn.split(fn.params_at + 1, fn.close[fn.params_at], ","):
        yield lo, hi, fn.end_at, fn._declarators(lo, hi)
    for block in fn.blocks():
        for stmt in block.kids:
            if stmt.kind == "decl":
                yield stmt.lo, stmt.hi - 1, block.hi, fn.declared(stmt)
    for stmt in fn.statements():
        if stmt.kind == "for":
            lo, hi = fn.split(*stmt.cond, ";")[0]
            yield lo, hi, stmt.hi, fn._declarators(lo, hi)


def rename_placeholder_locals(fn: TypedFunction) -> Iterator[tuple[str, list[Edit]]]:
    """Rename one unambiguous binding at a time, leaving qualified names and prototypes alone."""
    directives = {word for d in fn.directives for word in re.findall(r"\w+", d.text)}
    taken = {t.text for t in fn.toks} | set(fn.own_members) | directives
    candidates = {}
    repeated = set()
    for lo, hi, end, declarations in _declarations(fn):
        for name, kind, value in declarations:
            if not PLACEHOLDER.fullmatch(name):
                continue
            if name in candidates:
                repeated.add(name)
            candidates[name] = lo, hi, end, kind, value

    for name, (lo, hi, end, kind, value) in candidates.items():
        if name in repeated or name in directives or name in fn.own_members:
            continue
        words = {t.text for t in fn.toks[lo:hi]}
        if words & _UNSAFE or "[[" in fn.span(lo, hi):
            continue
        if any(fn.toks[lo].start < d.start < fn.toks[hi - 1].end for d in fn.directives):
            continue
        uses = fn.uses(name, fn.params_at + 1, fn.end_at)
        if not uses or not lo <= uses[0] < hi or uses[-1] >= end:
            continue
        # The tolerant parser also accepts block-scope function prototypes as direct initializers.
        if fn.word(uses[0] + 1) == "(":
            continue
        # A second declaration, a label or an unsupported use could refer to a different binding.
        if any(fn.word(i - 1) == "goto" or fn.word(i + 1) in ("::", ":")
               or (fn.toks[i - 1].kind == "name" and fn.word(i - 1) not in ("return", "sizeof"))
               for i in uses[1:]):
            continue
        prefix = {t.text for t in fn.toks[lo:uses[0]]}
        if prefix & directives or any(w.isupper() and len(w) > 1 for w in prefix):
            continue
        # Storage macros from headers can look like an extra type specifier.
        if not (prefix & {"struct", "enum", "class", "::"}) and len(kind.rstrip("*&").split()) > 1 and any(
            word not in BUILTIN for word in kind.rstrip("*&").split()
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
