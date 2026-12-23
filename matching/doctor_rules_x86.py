"""How near misses of MSVC 6 and 7 look, and which rewrites answer them.

A rule's test returns how sure it is and what it saw, or None. Being wrong costs a few milliseconds
of compiling, so a rule may speak up on weak signs, but then with little confidence.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import NamedTuple

from matching import rewrites_data as data
from matching import rewrites_flow as flow
from matching.cxx_types import TypedFunction
from matching.doctor_evidence import X86_REGISTER, Evidence
from matching.rewrites_flow import Edits

Finding = tuple[float, str] | None
_OPPOSITE = {
    frozenset(pair.split())
    for pair in ("je jne", "jl jge", "jg jle", "jb jae", "ja jbe", "js jns", "jp jnp")
}
_SIGNED, _UNSIGNED = {"jl", "jge", "jg", "jle"}, {"jb", "jae", "ja", "jbe"}
_TRUTH_SOURCE = re.compile(r"\b(?:return\s*\(?\s*(?:0|1|true|false)\b|true|false|bool)\b|!!|[!=]=|\?")


class Rule(NamedTuple):
    shape: str
    test: Callable[[Evidence, TypedFunction], Finding]
    rewrite: Callable[[TypedFunction], Iterator[Edits]]


def _body(fn: TypedFunction) -> str:
    return fn.span(fn.first, fn.end_at)


def _jumps(side) -> set[str]:
    return {line.mnemonic for line in side if line.mnemonic[0] == "j" and line.mnemonic != "jmp"}


def _bool_result(seen: Evidence, fn: TypedFunction) -> Finding:
    if not _TRUTH_SOURCE.search(_body(fn)):
        return None
    if seen.has(r"set\w+|sbb") or seen.has("neg"):
        ours = "setcc/sbb/neg" if any(
            line.mnemonic.startswith(("set", "sbb", "neg")) for line in seen.target
        ) else "a branch"
        return 0.92, f"a truth value is made with {ours} in the target"
    lines = {f"{line.mnemonic} {line.operands}" for line in (*seen.target, *seen.compiled)}
    if lines & {"mov eax, 1", "xor eax, eax", "mov al, 1", "xor al, al"}:
        return 0.6, "0 or 1 is loaded at another place"
    return None


def _exit_order(seen: Evidence, fn: TypedFunction) -> Finding:
    if not any(stmt.kind == "if" for stmt in fn.statements()) and "?" not in _body(fn):
        return None
    ours, theirs = _jumps(seen.target), _jumps(seen.compiled)
    if any(pair & ours and pair & theirs and ours != theirs for pair in _OPPOSITE):
        return 0.9, "a branch goes the opposite way"
    if "branch-target" in seen.result.diff_shapes or ours or theirs:
        return 0.55, "branches lead elsewhere"
    return (0.4, "the same code in another order") if seen.is_permuted else None


def _store_run(seen: Evidence, fn: TypedFunction) -> Finding:
    ours, theirs = seen.count("is_store")
    if not ours or not theirs:
        return None
    if seen.is_permuted:
        return 0.95, "the same stores in another order"
    return (0.5, "stores to the same places moved") if seen.stores_moved else None


def _ftol(seen: Evidence, fn: TypedFunction) -> Finding:
    if not any(node.kind == "cast" for _, node in fn.all_nodes()) and "float" not in _body(fn):
        return None
    if "ftol" in seen.references:
        return 0.93, "a call of __ftol stands elsewhere"
    if seen.has(r"f(?:ld|ild|st|stp|istp|xch)"):
        return 0.5, "x87 loads and stores differ"
    return None


def _hoisted_load(seen: Evidence, fn: TypedFunction) -> Finding:
    ours, theirs = seen.count("is_load")
    if ours != theirs:
        return 0.7, f"{ours} loads differ in the target, {theirs} here"
    if seen.result.saved_reg_diff or seen.result.frame_delta:
        return 0.5, "another set of registers is saved"
    return (0.35, "a load moved") if ours else None


def _reg_swap(seen: Evidence, fn: TypedFunction) -> Finding:
    if seen.swapped_compare:
        return 0.88, "a comparison has its operands exchanged"
    if seen.only_registers:
        return 0.85, "only registers differ"
    return (0.45, "the same instructions with other operands") if seen.same_opcodes else None


def _const_fold(seen: Evidence, fn: TypedFunction) -> Finding:
    ours, theirs = _jumps(seen.target), _jumps(seen.compiled)
    if ours & _SIGNED and theirs & _UNSIGNED or ours & _UNSIGNED and theirs & _SIGNED:
        return 0.87, "one comparison is signed, the other is not"
    if seen.has(r"set\w+|cmp|test") and not seen.only_registers:
        return 0.38, "a comparison differs"
    return None


def _self_this(seen: Evidence, fn: TypedFunction) -> Finding:
    if not fn.scope:
        return None
    operands = " ".join(line.operands for line in (*seen.target, *seen.compiled))
    if seen.only_registers or seen.same_opcodes:
        return 0.65, "a member function keeps its values in other registers"
    if set(X86_REGISTER.findall(operands)) & {"ecx", "esi", "edi"}:
        return 0.36, "a register that may hold `this` differs"
    return None


def _store_via_ref(seen: Evidence, fn: TypedFunction) -> Finding:
    if not any((*seen.count("is_store"), *seen.count("is_load"))) and not seen.has("lea"):
        return None
    if not any(data.assignment(fn, stmt) for stmt in fn.statements()):
        return None
    if seen.has("lea"):
        return 0.6, "the address of a place is computed first in one of them"
    return 0.42, "a store or the loads around it differ"


def _minmax(seen: Evidence, fn: TypedFunction) -> Finding:
    if next(flow.minmax(fn), None) is None or not seen.has(r"j\w+|cmp|mov|fcom\w*"):
        return None
    return 0.94, "a minimum or maximum is compared the other way"


X86_RULES = (
    Rule("bool-result", _bool_result, flow.bool_result),
    Rule("exit-order", _exit_order, flow.exit_order),
    Rule("store-run", _store_run, data.store_run),
    Rule("ftol", _ftol, data.ftol),
    Rule("hoisted-load", _hoisted_load, data.hoisted_load),
    Rule("reg-swap", _reg_swap, data.reg_swap),
    Rule("const-fold", _const_fold, flow.const_fold),
    Rule("r_self_this", _self_this, data.self_this),
    Rule("r_store_via_ref", _store_via_ref, data.store_via_ref),
    Rule("minmax", _minmax, flow.minmax),
)
