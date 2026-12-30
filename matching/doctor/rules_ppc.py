"""How near misses of CodeWarrior for PowerPC look, and which rewrites answer them."""
from __future__ import annotations

from matching.doctor import rewrites_data as data
from matching.doctor import rewrites_flow as flow
from matching.doctor import rewrites_ppc as ppc
from matching.cxx_types import TypedFunction
from matching.doctor.evidence import Evidence
from matching.doctor.rules_x86 import STRUCTURED_RULES, Finding, Rule

_FUSED = r"fn?m(?:add|sub)s?"


def _cror(seen: Evidence, fn: TypedFunction) -> Finding:
    if seen.has("cr(?:or|and|nor|xor|not|eqv|nand|orc|andc|move|set|clr)"):
        return 0.95, "bits of the condition register are combined in one of them"
    if seen.has("fcmp[ou]|b[a-z]+"):
        return 0.5, "a comparison or its branch differs"
    return None


def _fmadds(seen: Evidence, fn: TypedFunction) -> Finding:
    if seen.has(_FUSED):
        return 0.93, "a product and a sum are fused in one of them"
    return (0.5, "float arithmetic differs") if seen.has("f(?:mul|add|sub)s?") else None


def _lwzu(seen: Evidence, fn: TypedFunction) -> Finding:
    if seen.has("(?:l|st)f?[bhwsd][az]?u"):
        return 0.92, "a load or store moves its pointer in one of them"
    return None


def _const_slab(seen: Evidence, fn: TypedFunction) -> Finding:
    if seen.result.reloc_mismatches and seen.has("lf[sd]|lis|addi|lwz"):
        return 0.6, "a constant of the pool is another one"
    return None


def _reg_swap(seen: Evidence, fn: TypedFunction) -> Finding:
    if seen.swapped_compare or seen.only_registers:
        return 0.85, "only registers or the order of operands differ"
    return (0.4, "the same instructions with other operands") if seen.same_opcodes else None


def _exit_order(seen: Evidence, fn: TypedFunction) -> Finding:
    if not any(stmt.kind == "if" for stmt in fn.statements()):
        return None
    return (0.45, "a branch differs") if seen.has("b[a-z]*[+-]?") else None


def _store_via_ref(seen: Evidence, fn: TypedFunction) -> Finding:
    if next(data.store_via_ref(fn), None) is None:
        return None
    ours, theirs = (sum(seen.count(what)[side] for what in ("is_load", "is_store")) for side in (0, 1))
    if ours != theirs or seen.has("addi|add"):
        return 0.6, "the address of a place is computed first in one of them"
    return (0.42, "a store or the loads around it differ") if ours else None


def _minmax(seen: Evidence, fn: TypedFunction) -> Finding:
    if next(flow.minmax(fn), None) is None or not seen.has(r"b[a-z]*[+-]?|f?cmp\w*|f?mr|lf[sd]"):
        return None
    return 0.9, "a minimum, a maximum or both are chosen the other way"


PPC_RULES = (
    Rule("ppc_cror", _cror, ppc.cror),
    Rule("ppc_fmadds", _fmadds, ppc.fmadds),
    Rule("ppc_lwzu", _lwzu, ppc.lwzu),
    Rule("ppc_const_slab", _const_slab, ppc.const_slab),
    Rule("reg-swap", _reg_swap, data.reg_swap),
    Rule("exit-order", _exit_order, flow.exit_order),
    Rule("r_store_via_ref", _store_via_ref, data.store_via_ref),
    Rule("minmax", _minmax, flow.minmax),
    *STRUCTURED_RULES,
)
