"""CodeWarrior R5900 proposals. Only recompilation judges the type and FP hypotheses."""
from __future__ import annotations

import re

from matching.doctor import rewrites_data as data
from matching.doctor import rewrites_flow as flow
from matching.doctor.rewrites_alias import around
from matching.doctor.rules_x86 import STRUCTURED_RULES, Rule

_WIDTHS = ("int", "unsigned", "short", "unsigned short", "signed char", "unsigned char")
_SIGN = r"(?:l[bhw]u?|s[bh]|andi|slt[iu]*|d?s(?:ll|ra|rl)(?:32)?)"
_ARITH = r"(?:d?addu?|mul(?:t[0-9]?)?|(?:add|mul)\.s|and|xor|or)"
_BRANCH = r"(?:b(?:eq|ne|gt|le|lt|ge|c1)\w*|mov[nz]|slti?u?)"
_MEMORY = r"(?:l[bhw]u?|s[bhw]|[ls]wc1|[ls][dq])"
_OTHER = {
    "unsigned char": "signed char", "signed char": "unsigned char", "char": "unsigned char",
    "unsigned short": "short", "short": "unsigned short", "unsigned int": "int", "int": "unsigned int",
    "uint8_t": "signed char", "uint16_t": "short", "uint32_t": "int",
    "int8_t": "unsigned char", "int16_t": "unsigned short", "int32_t": "unsigned int",
}


def is_ee(arch, compiler):
    return arch.lower() in {"mips_32_le", "mips_r5900", "r5900", "mips-r5900"} and (
        compiler.lower().startswith(("mwps2_", "mwcc_ps2", "mwccps2"))
    )


def _rule(name, diagnosis, rewrite, confidence, finding):
    def test(seen, fn):
        if diagnosis(seen) and next(rewrite(fn), None):
            return confidence, finding
    return Rule("ee_" + name, test, rewrite)


def _frame(seen):
    return getattr(seen.result, "frame_delta", 0) or any(
        "$sp" in line.operands for line in (*seen.target, *seen.compiled)
    )


def _frames(fn):
    yield from data.decl_order(fn)
    # Compute one argument before the call, giving it its own live range.
    for stmt, node in fn.all_nodes():
        if node.kind == "cast" and stmt.kind in ("expr", "return"):
            kind = fn.span(node.lo+1, fn.close[node.lo])
            if kind in _WIDTHS or kind in ("float", "double"):
                temp = fn.fresh("spill")
                text = f"{kind} {temp} = {fn.span(node.lo, node.hi)};"
                yield around(fn, stmt, text, [fn.edit(node.lo, node.hi, temp)])
    yield from data.store_via_ref(fn)


def _widths(fn):
    # A narrowing store can hide whether the source was lb or lbu.
    # Change only the signedness of the read, never the stride.
    for name, kind in fn.locals.items():
        if not kind.endswith("*") or not (other := _OTHER.get(kind[:-1].strip())):
            continue
        reads = [fn.edit(at, at+1, f"(({other}*){name})") for at in fn.uses(name)
                 if fn.word(at-1) == "*" or fn.word(at+1) == "["]
        if reads:
            yield reads
    for _, node in fn.all_nodes():
        if node.kind == "cast":
            lo, hi = node.lo+1, fn.close[node.lo]
            kind = fn.span(lo, hi)
            if kind in (*_WIDTHS, "unsigned int", "signed int", "char"):
                for other in _WIDTHS:
                    if other != kind:
                        yield [fn.edit(lo, hi, other)]
    for stmt in fn.statements():
        for name, kind, _ in fn.declared(stmt):
            if kind not in (*_WIDTHS, "unsigned int", "char") or len(fn.declared(stmt)) != 1:
                continue
            at = next((i for i in range(stmt.lo, stmt.hi) if fn.word(i) == name), None)
            if at and fn.span(stmt.lo, at) == kind:
                for other in _WIDTHS:
                    if kind != other:
                        yield [fn.edit(stmt.lo, at, other)]


def _conversion(fn):
    for _, node in fn.all_nodes():
        if node.kind != "cast":
            continue
        kind = fn.span(node.lo+1, fn.close[node.lo])
        if kind not in (*_WIDTHS, "unsigned int"):
            continue
        part = node.parts[0]
        inner = flow.top(fn, part)
        if inner and inner.kind == "cast" and fn.span(inner.lo+1, fn.close[inner.lo]) == "int":
            yield [fn.edit(*part, fn.atom(*inner.parts[0]))]
        elif kind.startswith("unsigned"):
            yield [fn.edit(*part, "(int)" + fn.atom(*part))]
        elif kind == "int":
            yield [fn.edit(node.lo+1, fn.close[node.lo], "unsigned")]


def _operands(fn):
    for _, node in fn.all_nodes():
        if node.kind != "binary" or (op := fn.word(node.op)) not in {"+", "*", "|", "&", "^"}:
            continue
        left, right = node.parts
        a, b = fn.atom(*left), fn.atom(*right)
        yield [fn.edit(node.lo, node.hi, f"{b} {op} {a}")]
        for i, part in enumerate(node.parts):
            inner = flow.top(fn, part)
            if inner and inner.kind == "binary" and fn.word(inner.op) == op:
                x, y = (fn.atom(*p) for p in inner.parts)
                text = f"{x} {op} ({y} {op} {b})" if i == 0 else f"({a} {op} {x}) {op} {y}"
                yield [fn.edit(node.lo, node.hi, text)]


def _branches(fn):
    yield from flow.exit_order(fn)
    for stmt, node in fn.all_nodes():
        if stmt.kind == "return" and node.kind == "ternary" and (stmt.lo+1, stmt.hi-1) == (node.lo, node.hi):
            cond, yes, no = (fn.span(*part) for part in node.parts)
            yield [fn.edit(stmt.lo, stmt.hi, f"if ({cond}) return {yes}; return {no};")]
    yield from flow.minmax(fn)


def _cursor(fn):
    """A single access per iteration in a straight-line zero-based loop."""
    for stmt in fn.statements():
        if stmt.kind != "for" or len(parts := fn.split(*stmt.cond, ";")) != 3:
            continue
        if any(lo == hi for lo, hi in parts) or parts[0][1] - parts[0][0] < 3:
            continue
        start, test, step = (re.sub(r"\s+", "", fn.span(*p)) for p in parts)
        name = fn.word(parts[0][1]-3)
        if not name.isidentifier() or not start.endswith(name+"=0") or step not in (name+"++", "++"+name):
            continue
        if not test.startswith(name+"<") or "++" in test or "--" in test:
            continue
        body = stmt.kids[0]
        if body.kind == "block":
            if len(body.kids) != 1:
                continue
            body = body.kids[0]
        if body.kind != "expr" or any(fn.word(i) in ("?", "&&", "||") for i in range(body.lo, body.hi)):
            continue
        for at in range(body.lo, body.hi-2):
            base = fn.word(at)
            if not fn.locals.get(base, "").endswith("*") or len(fn.uses(base, stmt.lo, stmt.hi)) != 1:
                continue
            tokens = [fn.word(i) for i in range(at, at+4)]
            if tokens == [base, "[", name, "]"] and len(fn.uses(name, body.lo, body.hi)) == 1:
                cursor = fn.fresh("cursor")
                begin = "{ " + fn.locals[base] + " " + cursor + " = " + base + "; "
                end = fn.toks[stmt.hi-1].end
                yield [fn.before(stmt.lo, begin), fn.edit(at, at+4, f"(*{cursor}++)"), (end, end, " }")]
            elif fn.word(at-1) == "*" and fn.word(at+1) == "++" and not fn.uses(base, stmt.hi, fn.end_at):
                yield [fn.edit(at-1, at+2, f"{base}[{name}]")]


def _registers(seen):
    return seen.same_opcodes and not _frame(seen) and any(
        re.search(r"\$(?:[avtsf]\d+|at|gp)\b", line.operands) for line in seen.target
    )


MIPS_RULES = (
    _rule("frame", _frame, _frames, .92, "stack slots or SP adjustment differ"),
    _rule("float_conversion", lambda s: s.has(r"(?:cvt|trunc)\.w\.s|mfc1|bc1[tf]"), _conversion,
          .94, "float conversion or its unsigned range check differs"),
    _rule("width", lambda s: s.has(_SIGN), _widths, .85, "integer extension, load width or mask differs"),
    _rule("operands", lambda s: s.has(_ARITH), _operands, .87, "arithmetic order differs"),
    _rule("branch", lambda s: s.has(_BRANCH), _branches, .82, "branch layout or conditional move differs"),
    _rule("cursor", lambda s: s.has(_MEMORY) and s.has("addiu|addu|sll"), _cursor,
          .88, "indexed address computation differs"),
    _rule("registers", _registers, data.reg_swap, .65, "same opcodes with different register assignments"),
    _rule("stores", lambda s: s.has(r"s[bhwdq]|swc1"), data.store_run, .54, "store order or live ranges differ"),
    *STRUCTURED_RULES,
)
