"""Structured tail exits, adjacent guards and local lifetimes."""
from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import islice

from matching.cxx_source import ASSIGNMENTS, SourceError, SourceText, Stmt
from matching.cxx_types import TypedFunction
from matching.doctor.rewrites_flow import Edits
from modes.mode_a.lint import LintPolicy, lint_source

_STRICT = LintPolicy(strict_no_quirk_comments=True)
_SCALAR = re.compile(r"(?:(?:signed|unsigned) )?(?:int|short|long(?: long)?|char|bool|float|double|"
                     r"__int(?:8|16|32|64)|u?int(?:8|16|32|64)_t|size_t)|signed|unsigned")
_NUM = re.compile(r"(?<![\w.])\d[\d.]*(?:e\d+)?")


def _simple(kind: str) -> bool:
    return bool(_SCALAR.fullmatch(kind) or re.fullmatch(r"(?:\w+ )*\w+\s*\*+", kind))


def _one(stmt: Stmt) -> Stmt:
    return stmt.kids[0] if stmt.kind == "block" and len(stmt.kids) == 1 else stmt


def _guard(fn: TypedFunction, stmt: Stmt) -> bool:
    # The statement reader skips labels before a controlled statement.
    return (stmt.kind == "if" and len(stmt.kids) == 1 and stmt.kids[0].lo == stmt.cond[1] + 1
            and not fn._declarators(*stmt.cond))


def preserves_numbers(fn: TypedFunction, edits: Edits) -> bool:
    """Reject edits that move or drop even a repeated literal."""
    changed = fn.with_edits(edits)
    return changed is not None and _same_numbers(fn, changed)


def _same_numbers(fn: TypedFunction, changed: str) -> bool:
    if _NUM.findall(changed) != _NUM.findall(fn.text):
        return False
    before = [t.text for t in fn.toks if t.kind == "number"]
    try:
        return before == [t.text for t in SourceText(changed).toks if t.kind == "number"]
    except SourceError:
        return False


def _stable_default(fn: TypedFunction, lo: int, hi: int, guards) -> bool:
    """Only constants or by-value parameters unchanged by all the tests."""
    if hi != lo + 1:
        return False
    name = fn.word(lo)
    if fn.toks[lo].kind == "number" or name in ("true", "false"):
        return True
    for i in fn.uses(name):
        while fn.word(i - 1) == "(":
            i -= 1
        if fn.word(i - 1) == "&":
            return False
    params = fn.split(fn.params_at + 1, fn.close[fn.params_at], ",")
    if not any(n == name and _simple(t) and "volatile" not in fn.span(*part)
               for part in params for n, t, _ in fn._declarators(*part)):
        return False
    for guard in guards:
        for at in range(*guard.cond):
            if fn.word(at) in ("++", "--") or fn.word(at) in ASSIGNMENTS:
                return False
            if fn.word(at) == "(" and (fn.toks[at - 1].kind == "name" or fn.word(at - 1) in (")", "]")):
                return False
    return True


def _split_tail(fn: TypedFunction, kind: str, tail: list[Stmt]) -> Iterator[Edits]:
    last = tail.pop()
    if last.hi != last.lo + 3 or not tail or tail[-1].kind != "if":
        return
    name = fn.word(last.lo + 1)
    branch = tail.pop()
    arms, guards = [], []
    while branch.kind == "if":
        if fn._declarators(*branch.cond):
            return
        guards.append(branch)
        arms.append((fn.span(*branch.cond), _one(branch.kids[0])))
        if len(branch.kids) == 1:
            break
        branch = _one(branch.kids[1])
    if not tail or len(decls := fn.declared(tail[-1])) != 1:
        return
    decl = tail[-1]
    var, dtype, (lo, hi) = decls[0]
    if var != name or dtype != kind.replace(" *", "*"):
        return
    if lo == hi and fn.word(decl.hi - 2) != name:
        return
    if re.search(r"\b(static|extern|volatile|const)\b", fn.span(decl.lo, decl.hi)):
        return
    if lo < hi and not _stable_default(fn, lo, hi, guards):
        return
    if lo < hi and branch.kind == "if":
        default = fn.span(lo, hi)
    else:
        if branch.kind == "if":
            return
        arms.append(("", branch))
        default = ""
    lines, writes = [], []
    for cond, stmt in arms:
        if stmt.kind != "expr" or fn.word(stmt.lo) != name or fn.word(stmt.lo + 1) != "=":
            return
        if len(fn.split(stmt.lo + 2, stmt.hi - 1, ",")) != 1:
            return
        writes.append(stmt.lo)
        expr = fn.span(stmt.lo + 2, stmt.hi - 1)
        lines.append((f"if ({cond}) " if cond else "") + f"return {expr};")
    if fn.uses(name, decl.hi, last.lo) != writes:
        return
    if default:
        lines.append(f"return {default};")
    yield [fn.edit(decl.lo, last.hi, " ".join(lines))]


def _return_edits(fn: TypedFunction) -> Iterator[Edits]:
    """Keep expression evaluation on its original path unless the default is stable."""
    tail = list(fn.body.kids)
    if not tail or tail[-1].kind != "return" or fn.uses("goto"):
        return
    words = [fn.word(i) for i in range(fn.first, fn.name_at - 2 * len(fn.scope))
             if fn.word(i) not in ("static", "inline", "extern", '"C"', "__cdecl", "__stdcall",
                                   "__fastcall", "__thiscall", "__inline", "__forceinline")]
    kind = " ".join(words).replace("* *", "**")
    if not _simple(kind) or "volatile" in words:
        return
    count = len(fn.uses("return"))
    if count == 1:
        yield from _split_tail(fn, kind, tail)
        return
    last = tail.pop()
    guards = []
    while tail and _guard(fn, tail[-1]):
        stmt = tail.pop()
        arm = _one(stmt.kids[0])
        if arm.kind != "return" or arm.hi <= arm.lo + 2:
            break
        guards.append((stmt, arm))
    if not guards or count != len(guards) + 1 or last.hi <= last.lo + 2:
        return
    name = fn.fresh("rv")
    default = fn.span(last.lo + 1, last.hi - 1)
    tests = " else ".join(f"if ({fn.span(*s.cond)}) {name} = ({fn.span(a.lo + 1, a.hi - 1)});"
                          for s, a in reversed(guards))

    def tokens(arm):
        return [t.text for t in fn.toks[arm.lo + 1:arm.hi - 1]]

    for init in (False, True):
        if not init and tokens(guards[0][1]) == tokens(last):
            continue
        if init and not _stable_default(fn, last.lo + 1, last.hi - 1, (s for s, _ in guards)):
            continue
        start = f" = {default}" if init else ""
        end = "" if init else f" else {name} = ({default});"
        text = f"{kind} {name}{start}; {tests}{end} return {name};"
        yield [fn.edit(guards[-1][0].lo, last.hi, text)]


def return_unify(fn: TypedFunction) -> Iterator[Edits]:
    """Check literal order and strict lint in both directions."""
    for edits in _return_edits(fn):
        changed = fn.with_edits(edits)
        if changed is not None and _same_numbers(fn, changed) and lint_source(changed, policy=_STRICT).passed:
            yield edits


def _merges(fn: TypedFunction) -> Iterator[Edits]:
    for block in fn.blocks():
        for index, first in enumerate(block.kids):
            if not _guard(fn, first):
                continue
            a = fn.span(*first.cond)
            arm = _one(first.kids[0])
            if _guard(fn, arm):
                body = arm.kids[0]
                text = f"if (({a}) && ({fn.span(*arm.cond)})) {fn.span(body.lo, body.hi)}"
                yield [fn.edit(first.lo, first.hi, text)]
            if arm.kind != "return" or index + 1 == len(block.kids):
                continue
            second = block.kids[index + 1]
            if not _guard(fn, second):
                continue
            other = _one(second.kids[0])
            exit_text = fn.span(arm.lo, arm.hi)
            if other.kind == "return" and exit_text == fn.span(other.lo, other.hi):
                text = f"if (({a}) || ({fn.span(*second.cond)})) {exit_text}"
                yield [fn.edit(first.lo, second.hi, text)]


def guard_merge(fn: TypedFunction) -> Iterator[Edits]:
    """Short-circuit in the same order, never crossing a statement."""
    if fn.uses("goto"):
        return
    yield from islice((e for e in _merges(fn) if preserves_numbers(fn, e)), 8)


def _trivial(fn: TypedFunction, kind: str, seen: frozenset[str] = frozenset()) -> bool:
    """Only narrow aggregates when all their subobjects have trivial lifetimes."""
    if _simple(kind):
        return True
    if kind in seen or not (span := fn.class_body(kind)):
        return False
    if fn.word(span[0] - 2) != kind or re.search(r"[()=~:]|\bvolatile\b", fn.span(*span)):
        return False
    for start, end in fn.member_spans(*span):
        fields = fn._declarators(start, end - 1)
        if not fields or not all(_trivial(fn, t.rstrip("[]"), seen | {kind}) for _, t, _ in fields):
            return False
    return True


def block_scope_narrow(fn: TypedFunction) -> Iterator[Edits]:
    """Require a single lexical block and no address escape or repeated lifetime."""
    if fn.uses("goto"):
        return
    blocks = list(fn.blocks())
    loops = [s for s in fn.statements() if s.kind in ("for", "while", "do", "switch")]
    made = 0
    for decl in fn.body.kids:
        if decl.kind != "decl" or made == 8:
            break
        if len(items := fn.declared(decl)) != 1:
            continue
        name, kind, (lo, hi) = items[0]
        text = fn.span(decl.lo, decl.hi)
        if lo != hi or fn.word(decl.hi - 2) != name or re.search(r"\b(static|extern|volatile|const|typedef)\b", text):
            continue
        if not _trivial(fn, kind):
            continue
        uses = fn.uses(name, decl.hi)
        if not uses or any(fn.word(i - 1) == "&" or any(s.lo <= i < s.hi for s in loops) for i in uses):
            continue
        if any(s != decl and any(n == name for n, _, _ in fn.declared(s)) for s in fn.statements()):
            continue
        owners = {next(b.lo for b in reversed(blocks) if b.lo < i < b.hi) for i in uses}
        if len(owners) != 1 or fn.body_at in owners:
            continue
        edits = [fn.edit(decl.lo, decl.hi, ""), fn.before(owners.pop() + 1, text + " ")]
        if preserves_numbers(fn, edits):
            made += 1
            yield edits
