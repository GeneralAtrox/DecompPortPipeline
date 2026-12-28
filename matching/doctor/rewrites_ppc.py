"""Rewrites for near misses of Metrowerks CodeWarrior for PowerPC."""
from __future__ import annotations

from typing import Iterator

from matching.cxx_types import TypedFunction
from matching.doctor.rewrites_data import _hoists, sink_locals
from matching.doctor.rewrites_flow import Edits, negated

_OPPOSITE_STRICT = {">=": "<", "<=": ">"}
_REAL = ("float", "double", "f32", "f64")


def cror(fn: TypedFunction) -> Iterator[Edits]:
    """`a >= b` on floats is a compare and a `cror`, `!(a < b)` a compare alone. Also `a > b ||
    a == b`, and an `||` taken apart into a chain of `if`."""
    for _, node in fn.all_nodes():
        if node.kind == "binary" and (op := fn.word(node.op)) in _OPPOSITE_STRICT:
            a, b = (fn.atom(*part) for part in node.parts)
            yield [fn.edit(node.lo, node.hi, f"!({a} {_OPPOSITE_STRICT[op]} {b})")]
            yield [fn.edit(node.lo, node.hi, f"({a} {op[0]} {b} || {a} == {b})")]
        elif node.kind == "binary" and fn.word(node.op) in ("<", ">"):
            a, b = (fn.atom(*part) for part in node.parts)
            other = ">=" if fn.word(node.op) == "<" else "<="
            yield [fn.edit(node.lo, node.hi, f"!({a} {other} {b})")]
        elif node.kind == "not":
            text = negated(fn, (node.lo + 1, node.hi))
            if not text.startswith("!"):  # !(a < b) is a >= b, but for a NaN
                yield [fn.edit(node.lo, node.hi, f"({text})")]
        elif node.kind == "binary" and fn.word(node.op) == "||":
            one, two = (next(fn.nodes(*part), None) for part in node.parts)
            if one and two and {one.kind, two.kind} == {"binary"}:
                strict, equal = (one, two) if fn.word(two.op) == "==" else (two, one)
                sides = [[fn.span(*part) for part in side.parts] for side in (strict, equal)]
                op = fn.word(strict.op)
                if op in ("<", ">") and fn.word(equal.op) == "==" and set(sides[0]) == set(sides[1]):
                    yield [fn.edit(node.lo, node.hi, f"{sides[0][0]} {op}= {sides[0][1]}")]
    for stmt in fn.statements():
        if stmt.kind == "if" and len(stmt.kids) == 1:
            node = next(fn.nodes(*stmt.cond), None)
            if node and node.kind == "binary" and fn.word(node.op) == "||":
                one, two = (fn.span(*part) for part in node.parts)
                then = fn.inner(stmt.kids[0])
                chain = f"if ({one}) {{ {then} }} else if ({two}) {{ {then} }}"
                yield [fn.edit(stmt.lo, stmt.hi, chain)]


def fmadds(fn: TypedFunction) -> Iterator[Edits]:
    """A product and a sum in one expression can be fused. The order of the factors is kept."""
    yield from sink_locals(fn, "*")
    for stmt, node in fn.all_nodes():
        if node.kind != "binary" or fn.word(node.op) not in ("+", "-", "*"):
            continue
        op, (left, right) = fn.word(node.op), node.parts
        a, b = fn.atom(*left), fn.atom(*right)
        if op != "-":
            yield [fn.edit(node.lo, node.hi, f"{b} {op} {a}")]
        if op == "*":
            for kind in ("float", "double"):
                yield from _hoists(fn, stmt, node, kind)
        for part, text in ((left, a), (right, b)):
            inner = next(fn.nodes(*part), None)
            if op != "*" and inner and inner.kind == "binary" and fn.word(inner.op) == "*":
                yield [fn.edit(*part, f"(float)({text})")]


def lwzu(fn: TypedFunction) -> Iterator[Edits]:
    """`p[i]` in a counted loop as a pointer that moves: `*++q` updates while it loads."""
    for stmt in fn.statements():
        if stmt.kind != "for" or len(parts := fn.split(*stmt.cond, ";")) != 3:
            continue
        counter = fn.word(parts[2][0]) if fn.word(parts[2][0]) not in ("++",) else fn.word(
            parts[2][0] + 1
        )
        body = stmt.kids[0]
        places = [
            (at - 1, at + 3)
            for at in range(body.lo + 1, body.hi - 2)
            if fn.word(at) == "[" and fn.word(at + 1) == counter and fn.word(at + 2) == "]"
        ]
        for lo, hi in places:
            base, kind = fn.word(lo), fn.type_of(lo, lo + 1)
            if not kind or not kind.endswith(("*", "[]")) or len(places) != 1:
                continue
            item, name = kind.removesuffix("[]").removesuffix("*"), fn.fresh("cursor")
            for start, use in ((f"{base} - 1", f"*++{name}"), (base, f"*{name}++")):
                first = f"{item}* {name} = {start};"
                yield [fn.before(stmt.lo, "{ " + first + " "), fn.edit(lo, hi, f"({use})"),
                       (fn.toks[stmt.hi - 1].end,) * 2 + (" }",)]  # fmt: skip


def const_slab(fn: TypedFunction) -> Iterator[Edits]:
    """Constants at the top of the file in another order, which is their order in the pool."""
    run, at, start = [], 0, 0
    while at <= fn.first:
        if fn.word(at) == ";" and at < fn.first:
            words = [fn.word(i) for i in range(start, at)]
            if "const" in words[:3] and "=" in words and "(" not in words:
                run.append((start, at + 1))
            start = at + 1
        at = fn.step(at)
    texts = [fn.span(*part) for part in run]
    for index in range(len(run) - 1):
        order = texts[:]
        order[index : index + 2] = order[index : index + 2][::-1]
        yield [fn.edit(*part, text) for part, text in zip(run, order)]
