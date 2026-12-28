"""Classify score steers in a source or changes from a starter.

A ban rejects even a byte match. A match_only edit must never seed another attempt
unless verified. Content includes other structural edits, control is token-equivalence.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal

from matching.cxx_source import ASSIGNMENTS, BUILTIN, Range, SourceError, Stmt
from matching.cxx_types import TypedFunction
from modes.mode_a.lint_code import RAW
from modes.mode_a.lint_scope import SPECIFIERS, FileNames, file_scope, qualified
from modes.mode_a.lint_text import (
    Finding, Word, blanked, closing, comments, declarators, functions, joined, line_of, scope_heads, views, words_of,
)

Tier = Literal["ban", "match_only", "content", "control"]
_SCALAR = re.compile(r"(?:(?:unsigned|signed|short|long|int|char|float|double|bool|__int(?:8|16|32|64))\b\s*)+\**$")
_MUTATE = ASSIGNMENTS | {"++", "--"}


@dataclass(frozen=True)
class _Steer:
    tier: Tier
    rule: str
    line: int
    scope: str
    subject: str

    @property
    def key(self) -> tuple[str, ...]:
        return self.tier, self.rule, self.scope, self.subject


def _tokens(fn: TypedFunction, span: Range) -> tuple[str, ...]:
    lo, hi = span
    while fn.word(lo) == "(" and fn.close.get(lo) == hi - 1:
        lo, hi = lo + 1, hi - 1
    return tuple(token.text for token in fn.toks[lo:hi])


def _arm(fn: TypedFunction, stmt: Stmt) -> tuple[str, ...]:
    while stmt.kind == "block" and len(stmt.kids) == 1:
        stmt = stmt.kids[0]
    return _tokens(fn, (stmt.lo, stmt.hi))


def _simple_store(fn: TypedFunction, stmt: Stmt) -> str | None:
    if stmt.kind == "expr" and fn.word(stmt.lo + 1) == "=" and fn.toks[stmt.lo].kind == "name":
        return fn.word(stmt.lo)
    return None


def _plain_target(fn: TypedFunction, name: str, at: int) -> bool:
    """Resolve at the store. fn.locals also includes later declarations and closed blocks."""
    ranges = fn.split(fn.params_at + 1, fn.close[fn.params_at], ",")
    for stmt in fn.statements():
        if not stmt.lo < at < stmt.hi:
            continue
        if stmt.cond and (parts := fn.split(*stmt.cond, ";")):
            lo, hi = parts[0]
            if stmt.kind == "for" or any(t.text == "=" for t in fn.toks[lo:hi]):
                ranges.append((lo, hi))
        if stmt.kind == "block":
            ranges.extend((kid.lo, kid.hi - 1) for kid in stmt.kids if kid.kind == "decl" and kid.lo < at)
    kind = ""
    for lo, hi in ranges:
        for local, typ, _ in fn._declarators(lo, hi):
            if local == name:
                kind = "" if fn.word(lo) == "extern" else typ
    # Unknown types may overload assignment. A reference may alias observable storage.
    # A final star denotes ordinary pointer storage even when its pointee is volatile.
    return kind.endswith("*") or bool(_SCALAR.fullmatch(kind))


def _side_effect(fn: TypedFunction, lo: int, hi: int) -> bool:
    return any(
        fn.word(i) in _MUTATE | {"new", "delete", "throw", "volatile"}
        or fn.word(i) == "(" and (fn.toks[i - 1].kind == "name" or fn.word(i - 1) in (")", "]"))
        or "volatile" in fn.locals.get(fn.word(i), "")
        for i in range(lo, hi)
    )


def _dummy(fn: TypedFunction, stmt: Stmt, end: int) -> str | None:
    """A single forwarding use of a name. Exclude conversions, calls and changed values."""
    decl = fn.declared(stmt)
    if len(decl) != 1 or fn.word(stmt.lo) in ("static", "extern"):
        return None
    name, kind, value = decl[0]
    initial = _tokens(fn, value)
    if len(initial) != 1 or not initial[0].isidentifier() or initial[0] in ("true", "false", "nullptr"):
        return None
    other = initial[0]
    plain = kind.removesuffix("&")
    if not kind.endswith("&") and not (_SCALAR.fullmatch(plain) or plain.endswith("*") or plain == "auto"):
        return None
    actual = fn.locals.get(other)
    if actual and plain != "auto" and actual.removesuffix("&") != plain:
        return None
    uses = fn.uses(name, stmt.hi, end)
    if len(uses) != 1:
        return None
    at = uses[0]
    if fn.word(at - 1) in ("&", "++", "--") or fn.word(at + 1) in _MUTATE:
        return None
    if not kind.endswith("&"):
        # A call consuming the alias hasn't happened yet. Earlier calls or writes may
        # have changed the original, in which case this local holds a real snapshot.
        if any(fn.word(i) in ("++", "--") or fn.word(i) == other and fn.word(i + 1) in _MUTATE
               or fn.word(i) == "(" and fn.close[i] < at and fn.toks[i - 1].kind == "name"
               for i in range(stmt.hi, at)):
            return None
    return name


def _body(fn: TypedFunction, scope: str, start_line: int) -> Iterator[_Steer]:
    def mark(rule: str, at: int, subject: str, tier: Tier = "ban") -> _Steer:
        line = start_line + line_of(fn.text, fn.toks[at].start) - 1
        return _Steer(tier, rule, line, scope, subject)

    for stmt in fn.statements():
        if stmt.kind == "if" and len(stmt.kids) == 2:
            left, right = (_arm(fn, kid) for kid in stmt.kids)
            if left and left == right:
                yield mark("identical-arms", stmt.lo, " ".join(left))
        if stmt.kind != "block":
            continue
        for child in stmt.kids:
            if dummy := _dummy(fn, child, stmt.hi):
                yield mark("dummy-local", child.lo, dummy, "match_only")
        for first, second in zip(stmt.kids, stmt.kids[1:]):
            name = _simple_store(fn, first)
            if not name or name != _simple_store(fn, second):
                continue
            if fn.uses(name, second.lo + 2, second.hi):
                continue
            if not _plain_target(fn, name, first.lo):
                continue
            if not any(_side_effect(fn, s.lo + 2, s.hi - 1) for s in (first, second)):
                yield mark("dead-overwrite", first.lo, name)
    for _, node in fn.all_nodes():
        if node.kind == "ternary":
            left, right = (_tokens(fn, part) for part in node.parts[1:])
            if left and left == right:
                yield mark("identical-arms", node.op, " ".join(left))


def _parameters(params: list[str], names: FileNames, head: list[str]) -> bool:
    """A prior value declaration outweighs spelling conventions such as N or a_t."""
    if not params or params == [".", ".", "."]:
        return True
    params = qualified(params)
    first = params[0].removeprefix("::")
    binding = names.visible.get(first)
    if binding == "value" or not all(part.isidentifier() for part in first.split("::")):
        return False
    known = first in BUILTIN or binding is not None or first in head or first.endswith("_t") or "::" in first
    if len(params) == 1:
        return known
    if params[1] == "(":
        # A grouped pointer/reference declarator can name a callback or an array.
        end = closing([Word(t, 0) for t in params], 1)
        return (end + 1 < len(params) and params[end + 1] in ("(", "[")
                and any(t in ("*", "&", "&&") for t in params[2:min(end, 4)]))
    if params[1] == "[":
        return first in BUILTIN or binding is not None
    if params[1].isidentifier():
        return True
    if params[1] in ("*", "&", "&&"):
        return len(params) == 2 or (known or first[0].isupper()) and (
            params[2].isidentifier() or params[2] in ("*", "&", "(", "[", ",", "=")
        )
    return known and params[1] in (",", "=")


def _pointer_name(words: list[Word], pos: int, end: int) -> bool:
    """A possibly parenthesized pointer name with optional bounds, never fn()."""
    while pos < end and words[pos].text in ("volatile", "const"):
        pos += 1
    depth = 0
    while pos < end and words[pos].text == "(":
        depth += 1
        pos += 1
    if pos >= end or not words[pos].text.isidentifier():
        return False
    pos += 1
    while pos < end:
        if words[pos].text == "[":
            pos = closing(words, pos) + 1
        elif depth and words[pos].text == ")":
            depth -= 1
            pos += 1
        else:
            return False
    return not depth and pos == end


def _storage_declarator(words: list[Word], begin: int, stop: int, at: int, names: FileNames) -> bool:
    opening = begin
    while opening < stop:
        token = words[opening].text
        if token == "(" and words[opening - 1].text in (
            "alignas", "_Alignas", "__declspec", "_declspec", "__attribute__", "__attribute"
        ):
            opening = closing(words, opening) + 1
        elif token == "[" and opening + 1 < stop and words[opening + 1].text == "[":
            opening = closing(words, opening) + 1
        elif token in ("(", "[", "="):
            break
        else:
            opening += 1
    head = [w.text for w in words[begin:opening]]
    if "<" in head and any(name.endswith("_cast") for name in head):
        return False
    if opening >= stop or words[opening].text != "(":
        return at < opening
    end = closing(words, opening)
    inside = [w.text for w in words[opening + 1:end]]
    called = end + 1 < stop and words[end + 1].text == "("
    if at > opening:
        return (called and at < end and any(w.text == "*" for w in words[opening + 1:at])
                and _pointer_name(words, at + 1, end))
    if called:
        if "*" in inside:
            return False  # the volatile qualifies the pointed-to function's return type
        # (name)(parameters)
        opening = end + 1
        end = closing(words, opening)
        inside = [w.text for w in words[opening + 1:end]]
    if end + 1 < len(words) and words[end + 1].text in (
        "{", "const", "volatile", "noexcept", "override", "final", "&", "&&", "throw"
    ):
        return False
    return not _parameters(inside, names, head[:-1])


def _volatile_storage(words: list[Word], begin: int, at: int, names: FileNames) -> bool:
    """Only a shared type specifier applies to subsequent comma-separated declarators."""
    shared = True
    pos = begin
    while pos < at:
        token = words[pos].text
        if token in ("typedef", "using"):
            return False
        if token in ("(", "["):
            pos = closing(words, pos)
            if pos >= at:
                shared = False
        elif token in ("*", "&", "&&", "=", ","):
            shared = False
        pos += 1
    for lo, hi in declarators(words, begin):
        if at >= hi:
            continue
        if _storage_declarator(words, lo, hi, at, names):
            return True
        if not shared:
            break
    return False


def _scan(source: str) -> Iterator[_Steer]:
    source = joined(source)
    for view in views(blanked(source)):
        spans, bodies = [], {}
        for func in functions(view):
            brace = func.body_start
            bodies[brace] = func
            end = brace + len(func.body)
            spans.append((func.offset, brace, end, func.name))
            # Restore literal contents so different strings of the same length stay different.
            body = view[brace:end]
            body = re.sub(r"""".*?"|'.*?'""", lambda m: source[brace + m.start():brace + m.end()], body)
            try:
                fn = TypedFunction("void __check" + func.parameters.replace("\n", " ") + body, "__check")
                yield from _body(fn, func.name, line_of(view, brace))
            except SourceError:
                continue
        if not spans and any(t in view for t in ("?", "if", "=")):
            # A statement hunk with no enclosing signature.
            try:
                fn = TypedFunction("void __check(){" + source + ";}", "__check")
                yield from _body(fn, "", 1)
            except SourceError:
                pass
        words = words_of(view)
        outer = file_scope(view) if "volatile" in view else ""
        names = FileNames(RAW)
        heads = scope_heads(view) if outer else {}
        begin = 0
        for i, word in enumerate(words):
            if outer:
                begin = names.track(words, begin, i, heads, bodies)
            if word.text not in ("volatile", "__assume"):
                if not outer or not word.text.isidentifier():
                    continue
                start = i
                while start >= begin + 2 and words[start - 1].text == "::":
                    owner = words[start - 2].text
                    if not owner.isidentifier() or owner in SPECIFIERS:
                        break
                    start -= 2
                if names.visible.get("".join(w.text for w in words[start:i + 1])) != "volatile":
                    continue
            line = line_of(view, word.start)
            scope = next((name for lo, _, hi, name in spans if lo <= word.start < hi), "")
            after = words[i + 1].text if i + 1 < len(words) else ""
            if word.text == "__assume":
                if after == "(":
                    yield _Steer("ban", "assume", line, scope, "__assume")
                continue
            prefix = [w.text for w in words[begin:i]]
            suffix = []
            for w in words[i + 1:]:
                if w.text in (";", "=", "{", "}", ")", ",", "[", "("):
                    break
                suffix.append(w.text)
            static = "static" in prefix or "static" in suffix
            storage = (static or not outer[word.start].isspace()) and _volatile_storage(words, begin, i, names)
            tier: Tier = "ban" if storage else "match_only"
            yield _Steer(tier, "volatile", line, scope, " ".join(suffix))


def _new(before: str, after: str) -> list[_Steer]:
    old = Counter(item.key for item in dict.fromkeys(_scan(before)))
    result = []
    for item in dict.fromkeys(_scan(after)):
        if old[item.key]:
            old[item.key] -= 1
        else:
            result.append(item)
    return result


def classify_steers(before: str = "", after: str | None = None) -> Tier:
    """Highest new tier, or classify a single source without a starter."""
    if after is None:
        before, after = "", before
    if before == after:
        return "control"
    tiers = {item.tier for item in _new(before, after)}
    if "ban" in tiers:
        return "ban"
    if "match_only" in tiers:
        return "match_only"
    return "control" if _spelling(before) == _spelling(after) else "content"


def _spelling(source: str) -> list[str]:
    clean = list(source)
    for at, text in comments(source):
        clean[at:at + len(text)] = " " * len(text)
    return re.findall(r""""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\w+|\S""", "".join(clean))


def ban_findings(source: str) -> list[Finding]:
    """Mode A findings with original line numbers, including in conditional arms."""
    return list(dict.fromkeys(
        Finding("score-steer", s.line, f"{s.rule} {s.subject}") for s in _scan(source) if s.tier == "ban"
    ))


def has_match_only_steer(before: str, after: str) -> bool:
    """Callers must require verification before persisting any such candidate."""
    return any(s.tier == "match_only" for s in _new(before, after))
