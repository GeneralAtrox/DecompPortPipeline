"""MSVC 7+ code generator diagnostics. The x86 aligned-frame rule requires explicit /GL."""
from __future__ import annotations

import re
from collections.abc import Iterator

from matching.doctor import rewrites_data as data
from matching.doctor import rewrites_loop as loop
from matching.cxx_types import TypedFunction
from matching.doctor.evidence import Evidence
from matching.doctor.rules_msvc_c2 import C2_RULES, diagnose_msvc_c2 as diagnose_msvc_c2
from matching.doctor.rules_x86 import Finding, Rule
from matching.doctor.rewrites_flow import Edits

_SIZE = re.compile(r"\bsub\s+esp,\s*(0x[\da-f]+|\d+)\b|\bstwu\s+r1,\s*-(0x[\da-f]+|\d+)\(r1\)")
_ALIGN = re.compile(r"\b__m128[di]?\b|\b__declspec\s*\(\s*align\s*\(\s*16\s*\)\s*\)")


def _sides(seen: Evidence) -> tuple[str, str]:
    """Keep equal context too. The stack adjustment often agrees even when slots differ."""
    pairs = [row[2:].partition(" | ") for row in getattr(seen.result, "diff_lines", ())
             if row.startswith(("! ", "  ")) and " | " in row]
    return "\n".join(row[0] for row in pairs), "\n".join(row[2] for row in pairs)


def _frame(seen: Evidence, fn: TypedFunction) -> Finding:
    if not (seen.mismatch_class and seen.mismatch_class.frame_layout or seen.result.frame_delta):
        return None
    target, _ = _sides(seen)
    size = _SIZE.search(target)
    if size:
        count = int(size[1] or size[2], 0)
        order = "first IL use (<= 0x80)" if count <= 0x80 else "density sort (> 0x80)"
        return 0.86, f"target allocates {count:#x} bytes, check frame slots by {order}"
    return 0.61, "frame slots differ, check first IL use at <= 0x80 bytes and density sort above it"


def _schedule(seen: Evidence, fn: TypedFunction) -> Finding:
    if seen.is_permuted:
        return 0.78, "instruction order differs, check CSE operand order at the 0x400/0x800 temp-ID boundaries"
    return None


def _aligned(seen: Evidence, fn: TypedFunction) -> Finding:
    if not _ALIGN.search(fn.span(fn.body_at, fn.end_at)):
        return None
    target, compiled = _sides(seen)
    aligned = re.search(r"\band\s+esp,\s*(?:-16|-0x10|0xfffffff0)\b", compiled)
    spill = re.search(r"\bpush\s+ebx\b|\bmov\s+(?:dword ptr )?\[e[bs]p[^\]]*\],\s*ebx\b", compiled)
    # Require a use of incoming EBX, not a save, restore or assignment to it.
    for line in target.splitlines():
        if not re.search(r"\bebx\b", line) or re.search(r"\bpush\s+ebx\b", line):
            continue
        if re.search(r"\b(?:mov|lea|pop|xor|sub)\s+ebx(?:,|\s|$)", line):
            break
        if aligned and spill and not re.search(r"\[e[bs]p[^\]]*\],\s*ebx", line):
            return 0.88, "retail consumes ebx, /LTCG aligned locals may reserve ebx before inlining"
    return None


def _search_only(seen: Evidence, fn: TypedFunction) -> Finding:
    # The 6D permuter enumerates all rules. The pre-worker Doctor only runs diagnosed ones.
    return None


def _schedule_edits(fn: TypedFunction) -> Iterator[Edits]:
    yield from loop.loop_swap(fn)
    yield from loop.bit_test(fn)
    yield from data.reg_swap(fn)


def _diagnostic_only(fn: TypedFunction) -> Iterator[Edits]:
    # Changing alignment or a calling convention would change the program's contract.
    return iter(())


MODERN_RULES = (
    Rule("frame_layout", _frame, data.decl_order),
    Rule("schedule_perm", _schedule, _schedule_edits),
    Rule("local_ref_barrier", _search_only, loop.local_ref_barrier),
    *C2_RULES,
)
LTCG_RULE = Rule("ltcg_ebx", _aligned, _diagnostic_only)
