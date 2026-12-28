"""6D proposals for modern Microsoft compilers. Only the verifier can accept a proposal."""
from __future__ import annotations

from collections.abc import Iterator

from matching.cxx_source import Node, Range
from matching.cxx_types import TypedFunction
from matching.doctor.rewrites_flow import Edits, top

_INTEGER = frozenset("int signed unsigned long short char bool __int8 __int16 __int32".split())


def loop_swap(fn: TypedFunction) -> Iterator[Edits]:
    """Preserve the init scope and the body's own scope, including destructor order."""
    for stmt in fn.statements():
        if stmt.kind == "while":
            condition = fn.span(*stmt.cond)
            yield [fn.edit(stmt.lo, stmt.cond[1] + 1, f"for (; {condition}; )")]
        elif stmt.kind == "for":
            parts = fn.split(*stmt.cond, ";")
            if len(parts) != 3:  # range for
                continue
            init, condition, step = (fn.span(*part) for part in parts)
            body = stmt.kids[0]
            # A continue must still run the step. Labels can enter past the initializer.
            if any(fn.word(i) == "goto" or step and fn.word(i) == "continue"
                   for i in range(body.lo, body.hi)) or any(s.kind == "label" for s in body.walk()):
                continue
            text = fn.span(body.lo, body.hi)
            if step:
                text = f"{{ {text} {step}; }}"
            text = f"while ({condition or 'true'}) {text}"
            if init:
                text = f"{{ {init}; {text} }}"
            yield [fn.edit(stmt.lo, stmt.hi, text)]


def _binary(fn: TypedFunction, span: Range, op: str) -> Node | None:
    node = top(fn, span)
    if node and node.kind == "binary" and fn.word(node.op) == op:
        lo, hi = span
        while fn.word(lo) == "(" and fn.close.get(lo) == hi - 1:
            lo, hi = lo + 1, hi - 1
        if (node.lo, node.hi) == (lo, hi):
            return node
    return None


def _plain(fn: TypedFunction, value: Range) -> bool:
    lo, hi = value
    if hi != lo + 1 or fn.toks[lo].kind != "name":
        return False
    kind = fn.type_of(lo, hi)
    return bool(kind) and set(kind.split()) <= _INTEGER and kind.count("long") < 2


def bit_test(fn: TypedFunction) -> Iterator[Edits]:
    """Switch mask and shifted-bit tests on scalar operands, keeping the bool result."""
    for _, node in fn.all_nodes():
        if node.kind == "binary" and fn.word(node.op) == "!=" and fn.span(*node.parts[1]) == "0":
            mask = _binary(fn, node.parts[0], "&")
            shift = mask and _binary(fn, mask.parts[1], "<<")
            if not shift or fn.span(*shift.parts[0]) != "1":
                continue
            value, count = mask.parts[0], shift.parts[1]
            template = "(bool)(({} >> {}) & 1)"
        elif node.kind == "cast" and fn.span(node.lo + 1, fn.close[node.lo]) == "bool":
            mask = _binary(fn, node.parts[0], "&")
            shift = mask and _binary(fn, mask.parts[0], ">>")
            if not shift or fn.span(*mask.parts[1]) != "1":
                continue
            value, count = shift.parts
            template = "(({} & (1 << {})) != 0)"
        else:
            continue
        amount = fn.span(*count)
        if _plain(fn, value) and (_plain(fn, count) or amount.isdecimal() and int(amount) < 32):
            yield [fn.edit(node.lo, node.hi, template.format(fn.span(*value), amount))]


def _for_names(fn: TypedFunction) -> set[str]:
    """Names a for-init can hide, including declarators the simple reader cannot type."""
    names = set()
    for stmt in fn.statements():
        if stmt.kind != "for":
            continue
        parts = fn.split(*stmt.cond, ";")
        if not parts:
            continue
        lo, hi = parts[0]
        if declared := fn._declarators(lo, hi):
            names.update(name for name, *_ in declared)
        elif lo + 1 < hi and fn.toks[lo].kind == "name" and fn.word(lo + 1) != "=":
            # e.g. int (y)=0. Leave an ambiguous declarator alone.
            for start, end in fn.split(lo, hi, ","):
                lhs, *_ = fn.split(start, end, "=") or [(start, end)]
                names.update(fn.word(i) for i in range(*lhs) if fn.toks[i].kind == "name")
    return names


def local_ref_barrier(fn: TypedFunction) -> Iterator[Edits]:
    """Bind one multi-use scalar local. Do not cross a label or rewrite a shadowed name."""
    statements = list(fn.statements())
    if any(stmt.kind == "label" or fn.word(stmt.lo) == "goto" for stmt in statements):
        return
    for_names = _for_names(fn)
    for block in fn.blocks():
        for stmt in block.kids:
            decl = fn.declared(stmt)
            if len(decl) != 1:
                continue
            name, kind, _ = decl[0]
            if name in for_names or set(kind.split()) - (_INTEGER | {"float", "double"}):
                continue
            if any(fn.word(i) in ("const", "volatile", "static", "register", "extern")
                   for i in range(stmt.lo, stmt.hi)):
                continue
            uses = fn.uses(name, stmt.hi, block.hi)
            if len(uses) < 2 or any(
                (fn.toks[i - 1].kind == "name" and fn.word(i - 1) != "return")
                or (fn.word(i - 1) == "(" and fn.word(i - 2) == "decltype")
                for i in uses
            ):
                continue
            if any(other != stmt and any(n == name for n, *_ in fn.declared(other))
                   for other in statements):
                continue
            ref = fn.fresh("ref")
            end = fn.toks[stmt.hi - 1].end
            yield [(end, end, f" {kind}& {ref} = {name};"),
                   *(fn.edit(i, i + 1, ref) for i in uses)]
