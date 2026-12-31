"""Emit a single target ABI. Compare finished layouts to held-out field maps offline."""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import groupby
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from symbols.cold.hir_unify import RecoveredField, RecoveredStruct, UnifiedTypes


_RESERVED = set("""
alignas alignof and and_eq asm auto bitand bitor bool break case catch char char8_t char16_t
char32_t class compl concept const consteval constexpr constinit const_cast continue co_await
co_return co_yield decltype default delete do double dynamic_cast else enum explicit export extern
false float for friend goto if inline int long mutable namespace new noexcept not not_eq nullptr
operator or or_eq private protected public register reinterpret_cast requires return short signed
sizeof static static_assert static_cast struct switch template this thread_local throw true try
typedef typeid typename union unsigned using virtual void volatile wchar_t while xor xor_eq restrict
uintptr_t intptr_t ptrdiff_t size_t int8_t int16_t int32_t int64_t uint8_t uint16_t uint32_t uint64_t
NULL offsetof main DP_HIR_ASSERT
""".split())


def identifier(raw: str, used: set[str]) -> str:
    base = re.sub("[^a-zA-Z0-9_]+", "_", raw).strip("_") or "unnamed"
    if base[0].isdigit() or base in _RESERVED:
        base = "hir_" + base
    name, suffix = base, 1
    while name in used:
        suffix += 1
        name = f"{base}_{suffix}"
    used.add(name)
    return name


def _table_name(obj, offset):
    return f"{obj.name}_VTable" + (f"_0x{offset:02X}" if offset else "")


def layout_names(structs):
    return {s.name for s in structs} | {
        _table_name(s, slot.vptr_offset) for s in structs for slot in s.vtable_slots
    }


def _field_type(obj: RecoveredStruct, f: RecoveredField) -> str | None:
    if f.kind in ("vptr", "ptr") and f.width == obj.pointer_size:
        if f.kind == "vptr" and any(s.vptr_offset == f.offset for s in obj.vtable_slots):
            return f"struct {_table_name(obj, f.offset)} *"
        return "void *"
    if f.kind in ("int", "uint") and f.width in (1, 2, 4, 8):
        return f"{f.kind}{8*f.width}_t"
    if (f.kind, f.width) in {("float", 4), ("double", 8)}:
        return f.kind
    return None


def _definition(name, members, size, assertions):
    """Use the largest packing compatible with all known offsets and the byte extent."""
    if not size:  # Passed by address only. Leave the forward declaration incomplete.
        return []
    pack = next(n for n in (8, 4, 2, 1)
                if all(at % min(n, align) == size % min(n, align) == 0
                       for at, _, align, _, _ in members))
    lines = [f"#pragma pack(push, {pack})", f"struct {name} {{"]
    checks = []

    def gap(start, end):
        if end > start:
            lines.append(f"    unsigned char pad_0x{start:02X}[0x{end-start:02X}];")

    cursor = 0
    for offset, width, _, label, declaration in members:
        gap(cursor, offset)
        lines.append(f"    {declaration};")
        checks.append(f"DP_HIR_ASSERT({name}_{label}, offsetof(struct {name}, {label}) == 0x{offset:02X});")
        cursor = offset + width
    gap(cursor, size)
    lines.extend(["};", "#pragma pack(pop)"])
    if assertions:
        lines.extend(checks)
        lines.append(f"DP_HIR_ASSERT({name}_size, sizeof(struct {name}) == 0x{size:02X});")
    return lines + [""]


def _object(obj, assertions):
    members = []
    for field in obj.fields:
        label = f"field_0x{field.offset:02X}"
        typ = _field_type(obj, field)
        decl = f"{typ} {label}" if typ else f"unsigned char {label}[0x{field.width:02X}]"
        members.append((field.offset, field.width, field.width if typ else 1, label, decl))
    return _definition(obj.name, members, obj.alloc_size or obj.min_size, assertions)


def _vtable(obj, at, slots, assertions):
    members = []
    width = obj.pointer_size
    for slot in slots:
        label = f"slot_{slot.index}"
        args = [f"struct {obj.name} *"] + ["uintptr_t"] * (slot.arity - 1) if slot.arity else ["void"]
        decl = f"uintptr_t (*{label})({', '.join(args)})"
        members.append((slot.index * width, width, width, label, decl))
    size = members[-1][0] + width
    return _definition(_table_name(obj, at), members, size, assertions)


def emit_unified_header(unified: UnifiedTypes, *, emit_static_asserts: bool = True) -> str:
    """Generate C/C++ declarations. A native pointer must have the target width."""
    widths = {s.pointer_size for s in unified.structs}
    if len(widths) > 1:
        raise ValueError("emit separate headers for distinct pointer widths")
    lines = ["#pragma once", "#include <stddef.h>", "#include <stdint.h>", "#include <stdbool.h>", ""]
    if emit_static_asserts:
        lines.extend([
            "#if defined(__cplusplus)",
            "#define DP_HIR_ASSERT(name, cond) static_assert((cond), #name)",
            "#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L",
            "#define DP_HIR_ASSERT(name, cond) _Static_assert((cond), #name)",
            "#else",
            "#define DP_HIR_ASSERT(name, cond) typedef char dp_hir_assert_##name[(cond) ? 1 : -1]",
            "#endif",
        ])
        if widths:
            lines.append(f"DP_HIR_ASSERT(pointer_size, sizeof(void *) == {next(iter(widths))});")
    lines.extend(f"struct {s.name};" for s in unified.structs)
    lines.append("")
    for obj in unified.structs:
        for at, slots in groupby(obj.vtable_slots, lambda s: s.vptr_offset):
            lines.extend(_vtable(obj, at, slots, emit_static_asserts))
        lines.extend(_object(obj, emit_static_asserts))
    if emit_static_asserts:
        lines.extend(["#undef DP_HIR_ASSERT", ""])
    for sig in unified.signatures.values():
        args = [f"{typ} {name}" for name, typ in sig.params]
        lines.append(f"{sig.return_type} {sig.name}({', '.join(args) or 'void'});")
    return "\n".join(lines) + "\n"


@dataclass(frozen=True)
class LayoutScore:
    precision: float
    recall: float
    f1: float
    type_accuracy: float


def _assignment(rows, columns):
    """Maximum total offset overlap, one-to-one. Never use field types to break ties.

    Rectangular Hungarian algorithm. Rows are the smaller side. Column zero starts
    each augmenting path. Negated overlap is the cost of a pair.
    """
    if len(rows) > len(columns):
        for j, i in _assignment(columns, rows):
            yield i, j
        return
    n, m = len(rows), len(columns)
    costs = [[-len(a.keys() & b.keys()) for b in columns] for a in rows]
    u, v = [0] * (n + 1), [0] * (m + 1)
    owner, previous = [0] * (m + 1), [0] * (m + 1)
    for row in range(1, n + 1):
        owner[0] = row
        slack = [float("inf")] * (m + 1)
        visited = set()
        col = 0
        while owner[col]:
            visited.add(col)
            i = owner[col]
            step = float("inf")
            for j in range(1, m + 1):
                if j in visited:
                    continue
                cost = costs[i - 1][j - 1] - u[i] - v[j]
                if cost < slack[j]:
                    slack[j], previous[j] = cost, col
                if slack[j] < step:
                    step, next_col = slack[j], j
            for j in range(m + 1):
                if j in visited:
                    u[owner[j]] += step
                    v[j] -= step
                else:
                    slack[j] -= step
            col = next_col
        while col:
            owner[col] = owner[previous[col]]
            col = previous[col]
    for j, i in enumerate(owner[1:]):
        if i:
            yield i - 1, j


def _category(kind):
    kind = kind.lower().strip()
    if kind in ("vptr", "ptr", "pointer") or kind.endswith("*"):
        return "ptr"
    if re.fullmatch(r"u?int(?:\d+_t)?|(?:unsigned |signed )?(?:char|short|long|int)", kind):
        return "int"
    return kind


def score_against_ground_truth(
    unified: UnifiedTypes, truth_structs: Mapping[str, Mapping[int, tuple[int, str]]]
) -> LayoutScore:
    """Micro-average exact offsets. Width and type family count only in type accuracy.

    Every unmatched field remains in its denominator. Undefined ratios score zero.
    """
    found = [{f.offset: (f.width, f.kind) for f in obj.fields} for obj in unified.structs]
    truth = [truth_structs[name] for name in sorted(truth_structs)]
    predicted, expected = sum(map(len, found)), sum(map(len, truth))
    hits = typed = 0
    for i, j in _assignment(found, truth):
        for offset in found[i].keys() & truth[j].keys():
            hits += 1
            width, kind = found[i][offset]
            want_width, want_kind = truth[j][offset]
            typed += width == want_width and _category(kind) == _category(want_kind)
    return LayoutScore(hits / predicted if predicted else 0, hits / expected if expected else 0,
                       2 * hits / (predicted + expected) if hits else 0, typed / hits if hits else 0)
