"""Advisory x86 C2 diagnostics. No binary modifications or automatic source edits."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import TYPE_CHECKING

from matching.cxx_types import TypedFunction
from matching.doctor.evidence import Evidence
from matching.doctor.rules_x86 import Finding, Rule
from matching.symbol_names import find_function

if TYPE_CHECKING:
    from matching.doctor.doctor import DiffDiagnosis
    from matching.fast_verify import VerifyReport

_LOOPS = {"while", "for", "do"}
_SCRATCH = re.compile(r"\b(ecx|edx|cl|dl)\b")
_RMW = re.compile(r"(?:add|sub|and|or|xor|inc|dec|not|neg|shl|shr|sar)\s+")


def _hunks(seen):
    """Preserve matching context and never join instructions across an omitted range."""
    sides = ([], [])
    for row in getattr(seen.result, "diff_lines", ()):
        if not row.startswith(("! ", "  ")) or " | " not in row:
            if any(sides):
                yield sides
                sides = ([], [])
            continue
        left, right = row[2:].split(" | ", 1)
        if row.startswith("! "):
            right = right.rsplit("  ", 1)[0]
        for side, text in zip(sides, (left, right)):
            if match := re.fullmatch(r"\s*([0-9a-f]+)\s+(.+?)\s*", text):
                side.append((int(match[1], 16), match[2]))
    if any(sides):
        yield sides


def _arms(side):
    """A conditional branch followed by a fall-through arm jumping over the other arm."""
    ends = [i for i, (_, op) in enumerate(side) if re.match(r"(?:j\w+|ret\w*)\b", op)]
    for i, j, k in zip(ends, ends[1:], ends[2:]):
        if not re.match(r"j(?!mp)", side[i][1]) or not side[j][1].startswith("jmp "):
            continue
        if not side[k][1].startswith(("jmp ", "ret")):
            continue
        for arm, (first, end) in enumerate(((i + 1, j), (j + 1, k))):
            length = side[end][0] - side[first][0]
            if length >= 20:
                yield (length, tuple(op for _, op in side[first:end])), arm


def _tail(seen: Evidence, fn: TypedFunction) -> Finding:
    if not any(stmt.kind == "if" for stmt in fn.statements()):
        return None
    for left, right in _hunks(seen):
        a, b = set(_arms(left)), set(_arms(right))
        for block, arm in a - b:
            if (block, 1 - arm) in b - a:
                return .79, (f"identical {block[0]}-byte tail in opposite arms, check end-label "
                             "parity from do{}while(0), return_unify or a nested if")
    return None


def _weights(fn):
    """Estimate basic-block span with source statement positions."""
    loops = [s for s in fn.statements() if s.kind in _LOOPS]
    mentions = defaultdict(list)
    for block, (_, (lo, hi)) in enumerate(fn.expressions()):
        for i in range(lo, hi):
            token = fn.toks[i]
            if token.kind == "number" or token.text in fn.locals and fn.word(i - 1) not in (".", "->"):
                depth = sum(s.lo <= i < s.hi for s in loops)
                mentions[token.text].append((block, 8 ** depth))
    weights = {}
    for name, uses in mentions.items():
        if name in fn.locals or len(uses) > 1:
            weights[name] = (uses[-1][0] - uses[0][0] + 1) * sum(w for _, w in uses)
    return weights


def _priority(seen: Evidence, fn: TypedFunction) -> Finding:
    saved = " ".join(seen.result.saved_reg_diff)
    if not (seen.mismatch_class and seen.mismatch_class.regalloc_only
            or re.search(r"\be(?:bx|si|di|bp)\b", saved)):
        return None
    weights = _weights(fn)
    ranked = sorted(weights, key=lambda n: -weights[n])
    # Repeated literals contribute to the ranking but have no declaration order.
    original = {n: i for i, n in enumerate(fn.locals)}
    declared = [n for n in ranked if n in original]
    pairs = []
    for a, b in zip(declared, declared[1:]):
        if weights[a] == weights[b]:
            pairs.append(f"{a} tied with {b}")
        elif original[a] > original[b]:
            pairs.append(f"{a} ahead of {b} (inverted declaration order)")
    if not pairs:
        return None
    ranking = ", ".join(f"{n}={weights[n]}" for n in ranked[:8])
    return .64, "loop-weighted priority: " + ranking + ". " + ", ".join(pairs[:4])


def _exit(seen: Evidence, fn: TypedFunction) -> Finding:
    for left, right in _hunks(seen):
        for a, b in zip(_exits(left), _exits(right)):
            if _SCRATCH.sub("@", a) != _SCRATCH.sub("@", b):
                continue
            regs = set(_SCRATCH.findall(a)), set(_SCRATCH.findall(b))
            if any(regs in (({x}, {y}), ({y}, {x})) for x, y in (("cl", "dl"), ("ecx", "edx"))):
                return .81, "ECX/EDX scratch RMW before ret, check void vs non-void return signature"
    return None


def _exits(side):
    for i, (_, end) in enumerate(side):
        if not i or not end.startswith("ret"):
            continue
        op = side[i - 1][1]
        if _RMW.match(op) and (_SCRATCH.match(op.split(None, 1)[1])
                               or re.search(r"\],\s*(?:ecx|edx|cl|dl)$", op)):
            yield op
        elif i >= 3 and (store := re.fullmatch(r"mov (.*\[.+\]), (ecx|edx|cl|dl)", op)):
            memory, reg = store.groups()
            load, change = side[i - 3][1], side[i - 2][1]
            if (load == f"mov {reg}, {memory}" and _RMW.match(change)
                    and change.split(None, 1)[1].partition(",")[0] == reg):
                yield f"{load} / {change} / {op}"


def _inline(seen: Evidence, fn: TypedFunction) -> Finding:
    if not (seen.mismatch_class and seen.mismatch_class.inline_budget_or_helper):
        return None
    loops = [s for s in fn.statements() if s.kind in _LOOPS]
    calls = []
    for _, (lo, hi) in fn.expressions():
        for i in range(lo, hi):
            if fn.toks[i].kind != "name" or fn.word(i + 1) != "(" or fn.word(i) == "sizeof":
                continue
            args = fn.split(i + 2, fn.close[i + 1], ",")
            reasons = []
            if any(s.hi <= i for s in loops) and not any(s.lo <= i < s.hi for s in loops):
                reasons.append("post-loop")
            if any(b == a + 1 and (fn.toks[a].kind in ("number", "string")
                                   or fn.word(a) in ("true", "false", "NULL")) for a, b in args):
                reasons.append("constant argument")
            if reasons:
                calls.append(f"{fn.word(i)} ({', '.join(reasons)})")
    if calls:
        return .72, "check inline cost at " + ", ".join(calls)
    return None


def _frame(seen: Evidence, fn: TypedFunction) -> Finding:
    for left, right in _hunks(seen):
        def prologue(side):
            return side[:2] == [(0, "push ebp"), (1, "mov ebp, esp")]

        if prologue(left) and not prologue(right) and right and right[0][0] == 0:
            if not any(re.match(r"and esp,\s*(?:-16|-0x10|0xfffffff0)\b", op) for _, op in left):
                return .58, "EBP frame without stack realignment, check a __declspec(align(16)) global touch"
    return None


def _no_edits(fn):
    return iter(())


C2_RULES = (
    Rule("tail_merge_parity", _tail, _no_edits),
    Rule("reg_priority_weight", _priority, _no_edits),
    Rule("exit_edx_live", _exit, _no_edits),
    Rule("inline_cost_postloop", _inline, _no_edits),
)
_FRAME = Rule("align16_ebp_frame", _frame, _no_edits)


def diagnose_msvc_c2(report: VerifyReport, source: str, *, compiler: str,
                     ltcg: bool = False) -> list[DiffDiagnosis]:
    """Pass flags after the compiler ID, e.g. 'msvc7.1 /O2'. None of these rules needs /GL."""
    from matching.doctor.doctor import DiffDiagnosis

    version = re.match(r"msvc(\d+)", compiler.lower())
    if report.verified or not version or int(version[1]) < 7:
        return []
    fn, seen = find_function(source, report.symbol_id), Evidence(report)
    rules = C2_RULES
    if int(version[1]) == 7 and "/o2" in compiler.lower().split():
        rules += (_FRAME,)
    return sorted((DiffDiagnosis(rule.shape, *finding) for rule in rules
                   if (finding := rule.test(seen, fn))), key=lambda d: -d.confidence)
